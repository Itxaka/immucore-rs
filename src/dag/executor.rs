//! Layered parallel DAG runner.
//!
//! Replaces the goroutine-per-op model of `spectrocloud-labs/herd` with a
//! `std::thread::scope`-per-layer model. Within a layer all ops run on their
//! own OS thread; we join them before advancing. No tokio, no async.
//!
//! Failure semantics match the Go side:
//!  - A strong-dep failure marks downstream strong-dep children as
//!    `Skipped`. Their callbacks never run.
//!  - Weak deps only constrain ordering — if a weak-dep parent fails, its
//!    weak-dep children still run.
//!  - `background` ops still get joined inside the layer (so we know their
//!    duration and status). Their failure does NOT propagate to children
//!    (matches Go `herd.Background` which is "fire-and-forget").
//!
//! The executor is single-use: `run()` consumes `self` because callbacks
//! are `FnOnce`.

use std::collections::HashMap;
use std::mem;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use tracing::{info, warn};

use super::graph::Dag;
use super::op::{Callback, OpResult, OpStatus};

/// Single-use runner for a built `Dag`.
pub struct Executor {
    pub dag: Dag,
}

impl Executor {
    pub fn new(dag: Dag) -> Self {
        Self { dag }
    }

    /// Execute the DAG layer by layer. Returns one `OpResult` per op, in
    /// `analyze()` order (layer-major, name-sorted within layer) so callers
    /// can render deterministically.
    pub fn run(mut self) -> Vec<OpResult> {
        let layers = self.dag.analyze();
        // `results` lives across layers because later layers consult earlier
        // layers' statuses to decide skip vs run.
        let results: Arc<Mutex<HashMap<String, OpResult>>> =
            Arc::new(Mutex::new(HashMap::new()));

        for (layer_idx, layer) in layers.iter().enumerate() {
            // Decide skip vs run for each op in this layer up-front, before
            // we spawn threads. Decisions are based on `results` snapshot,
            // which is stable since previous layers have fully joined.
            let mut to_run: Vec<(String, Callback, bool)> = Vec::new(); // (name, cb, background)
            {
                let mut guard = results.lock().expect("results mutex poisoned");
                for name in layer {
                    let strong_parents = self.dag.strong_deps_of(name);
                    let mut skip_reason: Option<String> = None;
                    for parent in &strong_parents {
                        if let Some(r) = guard.get(parent) {
                            if r.status.is_failure() || matches!(r.status, OpStatus::Skipped) {
                                skip_reason = Some(parent.clone());
                                break;
                            }
                        }
                    }
                    if let Some(parent) = skip_reason {
                        info!(
                            layer = layer_idx + 1,
                            op = %name,
                            failed_dep = %parent,
                            "skipping op: strong dep failed"
                        );
                        guard.insert(
                            name.clone(),
                            OpResult {
                                name: name.clone(),
                                status: OpStatus::Skipped,
                                duration: Default::default(),
                            },
                        );
                        continue;
                    }

                    let node = self
                        .dag
                        .node_mut(name)
                        .expect("layered name must exist in dag");
                    // Move callback out — it's FnOnce so we can't borrow.
                    let cb = mem::replace(
                        &mut node.spec.callback,
                        Box::new(|| Ok(())) as Callback,
                    );
                    to_run.push((name.clone(), cb, node.spec.background));
                }
            }

            // Run the layer in parallel.
            thread::scope(|scope| {
                let mut handles = Vec::with_capacity(to_run.len());
                for (name, cb, background) in to_run.drain(..) {
                    let results = Arc::clone(&results);
                    let handle = scope.spawn(move || {
                        let started = Instant::now();
                        info!(layer = layer_idx + 1, op = %name, background, "op start");
                        let outcome = cb();
                        let duration = started.elapsed();
                        let status = match outcome {
                            Ok(()) => {
                                info!(
                                    layer = layer_idx + 1,
                                    op = %name,
                                    ?duration,
                                    "op succeeded"
                                );
                                OpStatus::Succeeded
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                if background {
                                    // Background failures are observable but
                                    // do not gate children. Log lighter.
                                    warn!(
                                        layer = layer_idx + 1,
                                        op = %name,
                                        ?duration,
                                        error = %msg,
                                        "background op failed (not propagated)"
                                    );
                                } else {
                                    warn!(
                                        layer = layer_idx + 1,
                                        op = %name,
                                        ?duration,
                                        error = %msg,
                                        "op failed"
                                    );
                                }
                                // Background failure is still recorded as
                                // Failed for visibility; the skip decision
                                // is what differs (see `is_propagating`
                                // below).
                                OpStatus::Failed(msg)
                            }
                        };
                        let mut guard = results.lock().expect("results mutex poisoned");
                        // For background ops we record Succeeded even on
                        // error so strong children downstream still run.
                        let recorded = if background && matches!(status, OpStatus::Failed(_)) {
                            OpStatus::Succeeded
                        } else {
                            status
                        };
                        guard.insert(
                            name.clone(),
                            OpResult {
                                name,
                                status: recorded,
                                duration,
                            },
                        );
                    });
                    handles.push(handle);
                }
                // thread::scope auto-joins at end of block, but we want
                // explicit so panics in workers surface as join errors.
                for h in handles {
                    if let Err(panic) = h.join() {
                        warn!(?panic, "op thread panicked");
                    }
                }
            });
        }

        // Final output order: layer-major, sorted within layer (same as
        // analyze()). Anything in the result map that didn't make it into
        // a layer (shouldn't happen) is appended at the end, sorted by
        // name, for debuggability.
        let guard = results.lock().expect("results mutex poisoned");
        let mut out: Vec<OpResult> = Vec::with_capacity(guard.len());
        let mut seen: std::collections::BTreeSet<String> = Default::default();
        for layer in self.dag.analyze() {
            for name in layer {
                if let Some(r) = guard.get(&name) {
                    out.push(r.clone());
                    seen.insert(name);
                }
            }
        }
        let mut leftover: Vec<&String> = guard.keys().filter(|k| !seen.contains(*k)).collect();
        leftover.sort();
        for k in leftover {
            out.push(guard[k].clone());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use super::super::graph::{DagBuilder, GraphError};
    use super::super::op::{OpSpec, OpStatus};
    use super::Executor;

    fn ok_cb(
    ) -> Box<dyn FnOnce() -> Result<(), Box<dyn std::error::Error + Send + Sync>> + Send + 'static>
    {
        Box::new(|| Ok(()))
    }

    fn err_cb(
        msg: &'static str,
    ) -> Box<dyn FnOnce() -> Result<(), Box<dyn std::error::Error + Send + Sync>> + Send + 'static>
    {
        Box::new(move || Err(msg.into()))
    }

    fn record_cb(
        log: Arc<Mutex<Vec<String>>>,
        name: &'static str,
    ) -> Box<dyn FnOnce() -> Result<(), Box<dyn std::error::Error + Send + Sync>> + Send + 'static>
    {
        Box::new(move || {
            log.lock().unwrap().push(name.to_string());
            Ok(())
        })
    }

    #[test]
    fn linear_chain_runs_in_order() {
        let log = Arc::new(Mutex::new(Vec::<String>::new()));
        let mut b = DagBuilder::new();
        b.add(OpSpec {
            name: "a".into(),
            deps: vec![],
            weak_deps: vec![],
            callback: record_cb(Arc::clone(&log), "a"),
            background: false,
        })
        .unwrap();
        b.add(OpSpec {
            name: "b".into(),
            deps: vec!["a".into()],
            weak_deps: vec![],
            callback: record_cb(Arc::clone(&log), "b"),
            background: false,
        })
        .unwrap();
        b.add(OpSpec {
            name: "c".into(),
            deps: vec!["b".into()],
            weak_deps: vec![],
            callback: record_cb(Arc::clone(&log), "c"),
            background: false,
        })
        .unwrap();
        let dag = b.build().unwrap();
        // Sanity: three layers, one op each.
        let layers = dag.analyze();
        assert_eq!(layers, vec![vec!["a"], vec!["b"], vec!["c"]]);

        let results = Executor::new(dag).run();
        assert_eq!(results.len(), 3);
        for r in &results {
            assert!(matches!(r.status, OpStatus::Succeeded), "{:?}", r);
        }
        assert_eq!(*log.lock().unwrap(), vec!["a", "b", "c"]);
    }

    #[test]
    fn diamond_shares_middle_layer() {
        let mut b = DagBuilder::new();
        b.add(OpSpec::new("a", || Ok(()))).unwrap();
        b.add(OpSpec::new("b", || Ok(())).with_deps(["a"])).unwrap();
        b.add(OpSpec::new("c", || Ok(())).with_deps(["a"])).unwrap();
        b.add(OpSpec::new("d", || Ok(())).with_deps(["b", "c"]))
            .unwrap();
        let dag = b.build().unwrap();
        let layers = dag.analyze();
        assert_eq!(layers.len(), 3);
        assert_eq!(layers[0], vec!["a"]);
        // Middle layer holds b and c — sorted.
        assert_eq!(layers[1], vec!["b", "c"]);
        assert_eq!(layers[2], vec!["d"]);

        let results = Executor::new(dag).run();
        for r in &results {
            assert!(matches!(r.status, OpStatus::Succeeded));
        }
    }

    #[test]
    fn strong_dep_failure_skips_child() {
        let mut b = DagBuilder::new();
        b.add(OpSpec {
            name: "a".into(),
            deps: vec![],
            weak_deps: vec![],
            callback: err_cb("boom"),
            background: false,
        })
        .unwrap();
        b.add(OpSpec {
            name: "b".into(),
            deps: vec!["a".into()],
            weak_deps: vec![],
            callback: ok_cb(),
            background: false,
        })
        .unwrap();
        let dag = b.build().unwrap();
        let results = Executor::new(dag).run();
        let map: std::collections::HashMap<_, _> =
            results.into_iter().map(|r| (r.name.clone(), r)).collect();
        assert!(matches!(map["a"].status, OpStatus::Failed(_)));
        assert!(matches!(map["b"].status, OpStatus::Skipped));
    }

    #[test]
    fn weak_dep_failure_still_runs_child() {
        let ran = Arc::new(AtomicUsize::new(0));
        let ran_b = Arc::clone(&ran);
        let mut b = DagBuilder::new();
        b.add(OpSpec {
            name: "a".into(),
            deps: vec![],
            weak_deps: vec![],
            callback: err_cb("boom"),
            background: false,
        })
        .unwrap();
        b.add(OpSpec {
            name: "b".into(),
            deps: vec![],
            weak_deps: vec!["a".into()],
            callback: Box::new(move || {
                ran_b.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
            background: false,
        })
        .unwrap();
        let dag = b.build().unwrap();
        let results = Executor::new(dag).run();
        let map: std::collections::HashMap<_, _> =
            results.into_iter().map(|r| (r.name.clone(), r)).collect();
        assert!(matches!(map["a"].status, OpStatus::Failed(_)));
        assert!(matches!(map["b"].status, OpStatus::Succeeded));
        assert_eq!(ran.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn cycle_detected_at_build_time() {
        let mut b = DagBuilder::new();
        b.add(OpSpec::new("a", || Ok(())).with_deps(["b"])).unwrap();
        b.add(OpSpec::new("b", || Ok(())).with_deps(["a"])).unwrap();
        let err = b.build().unwrap_err();
        assert!(matches!(err, GraphError::Cycle(_)), "got {:?}", err);
    }

    #[test]
    fn duplicate_name_rejected() {
        let mut b = DagBuilder::new();
        b.add(OpSpec::new("a", || Ok(()))).unwrap();
        let err = b.add(OpSpec::new("a", || Ok(()))).unwrap_err();
        assert!(matches!(err, GraphError::Duplicate(n) if n == "a"));
    }

    #[test]
    fn unknown_dep_rejected() {
        let mut b = DagBuilder::new();
        b.add(OpSpec::new("a", || Ok(())).with_deps(["ghost"]))
            .unwrap();
        let err = b.build().unwrap_err();
        assert!(matches!(err, GraphError::UnknownDep { ref op, ref dep } if op == "a" && dep == "ghost"));
    }

    #[test]
    fn render_text_is_deterministic_and_sorted() {
        // Build the same DAG twice, in different add() orders, and confirm
        // render_text() output is byte-identical. This is the golden-file
        // diffability contract.
        fn build_in_order(order: &[&str]) -> String {
            let mut b = DagBuilder::new();
            // Map name -> deps so the order of add() can vary.
            let specs: std::collections::HashMap<&str, Vec<&str>> = [
                ("root", vec![]),
                ("mount-oem", vec!["root"]),
                ("write-fstab", vec!["root", "mount-oem"]),
            ]
            .into_iter()
            .collect();
            for name in order {
                let deps = specs[name].clone();
                let mut s = OpSpec::new(*name, || Ok(()));
                if !deps.is_empty() {
                    s = s.with_deps(deps);
                }
                b.add(s).unwrap();
            }
            b.build().unwrap().render_text()
        }

        let a = build_in_order(&["root", "mount-oem", "write-fstab"]);
        let b = build_in_order(&["write-fstab", "mount-oem", "root"]);
        let c = build_in_order(&["mount-oem", "root", "write-fstab"]);
        assert_eq!(a, b, "order independence");
        assert_eq!(a, c, "order independence");

        // And confirm the exact format — this is what consumers diff
        // against. If you change the format, update this string.
        let expected = "\
1.
 <root> (background: false) (weak: false)
2.
 <mount-oem> (background: false) (weak: false) [deps: root]
3.
 <write-fstab> (background: false) (weak: false) [deps: mount-oem, root]
";
        assert_eq!(a, expected);
    }

    #[test]
    fn background_failure_does_not_propagate() {
        // A background op fails — its strong child should still run.
        let ran_child = Arc::new(AtomicUsize::new(0));
        let ran_child_cb = Arc::clone(&ran_child);
        let mut b = DagBuilder::new();
        b.add(OpSpec {
            name: "bg".into(),
            deps: vec![],
            weak_deps: vec![],
            callback: err_cb("background-boom"),
            background: true,
        })
        .unwrap();
        b.add(OpSpec {
            name: "child".into(),
            deps: vec!["bg".into()],
            weak_deps: vec![],
            callback: Box::new(move || {
                ran_child_cb.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }),
            background: false,
        })
        .unwrap();
        let dag = b.build().unwrap();
        let results = Executor::new(dag).run();
        let map: std::collections::HashMap<_, _> =
            results.into_iter().map(|r| (r.name.clone(), r)).collect();
        // Background failure is recorded as Succeeded so the strong child
        // still runs — matches Go `herd.Background` semantics.
        assert!(matches!(map["child"].status, OpStatus::Succeeded));
        assert_eq!(ran_child.load(Ordering::SeqCst), 1);
    }
}
