use std::fmt::Display;
use std::marker::PhantomData;

use super::types::{CheckReturn, CheckState};
use crate::context::Ctx;
use crate::{log_debug, log_error};

/// Host state collected once per run by a dependency, then read by many checks.
///
/// A `State` is only a key, declared as a `static`: the value lives in the
/// [`Ctx`] of the run, so every run collects its own and drops it at the end.
///
/// Three conditions are told apart:
///
/// - the collection succeeded, the value is available.
/// - the collection ran and failed, the error is the reason, usually missing
///   permissions or a missing binary.
/// - the collection never ran, a dependency is missing from the check.
pub struct State<T> {
    /// Name of the collected state, used to build messages.
    label: &'static str,
    _value: PhantomData<fn() -> T>,
}

impl<T: Send + Sync + 'static> State<T> {
    /// Create a state key, `label` names it in the messages.
    pub const fn new(label: &'static str) -> Self {
        State {
            label,
            _value: PhantomData,
        }
    }

    /// Statics have distinct addresses, it identifies the state in a run.
    fn key(&'static self) -> usize {
        self as *const Self as usize
    }

    /// Collect the state into `ctx`, this is the body of a `DependencyFn`.
    pub fn init<F, E>(&'static self, ctx: &Ctx, fetch: F)
    where
        F: FnOnce() -> Result<T, E>,
        E: Display,
    {
        ctx.states().slot(self.key()).get_or_init(|| match fetch() {
            Ok(value) => {
                log_debug!("initialized {}", self.label);
                Ok(Box::new(value))
            }
            Err(err) => {
                log_error!("failed to initialize {}: {}", self.label, err);
                Err(err.to_string())
            }
        });
    }

    /// Borrow the collected state, or the reason it is unavailable.
    pub fn try_get<'c>(&'static self, ctx: &'c Ctx) -> Result<&'c T, String> {
        let collected = ctx.states().get(self.key()).and_then(|slot| slot.get());
        match collected {
            Some(Ok(value)) => Ok(value
                .downcast_ref::<T>()
                .expect("a state key always stores its own type")),
            Some(Err(err)) => Err(format!("{}: {}", self.label, err)),
            None => Err(format!(
                "internal error: {} was never initialized, a dependency is missing",
                self.label
            )),
        }
    }

    /// Same as [`State::try_get`], with the reason as a ready to use warning.
    pub fn get<'c>(&'static self, ctx: &'c Ctx) -> Result<&'c T, CheckReturn> {
        self.try_get(ctx)
            .map_err(|err| (CheckState::Warning, Some(err)))
    }

    /// Run `check` on the collected state.
    ///
    /// When the state is unavailable the reason is returned as a warning, so
    /// checks do not have to handle the missing state themselves.
    pub fn with<F>(&'static self, ctx: &Ctx, check: F) -> CheckReturn
    where
        F: FnOnce(&T) -> CheckReturn,
    {
        match self.get(ctx) {
            Ok(value) => check(value),
            Err(warning) => warning,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static STATE: State<u8> = State::new("test state");

    #[test]
    fn test_state_never_initialized() {
        let ctx = Ctx::new();

        let err = STATE.try_get(&ctx).unwrap_err();
        assert!(err.contains("test state"), "{:?}", err);
        assert!(err.contains("never initialized"), "{:?}", err);

        let (state_result, message) = STATE.with(&ctx, |_| (CheckState::Pass, None));
        assert_eq!(state_result, CheckState::Warning);
        assert!(message.unwrap().contains("never initialized"));
    }

    #[test]
    fn test_state_init_failure_keeps_reason() {
        let ctx = Ctx::new();
        STATE.init(&ctx, || Err::<u8, String>("permission denied".to_string()));

        let (state_result, message) = STATE.with(&ctx, |_| (CheckState::Pass, None));
        assert_eq!(state_result, CheckState::Warning);
        assert_eq!(
            message.unwrap(),
            "test state: permission denied".to_string()
        );
    }

    #[test]
    fn test_state_init_success() {
        let ctx = Ctx::new();
        STATE.init(&ctx, || Ok::<u8, String>(42));

        assert_eq!(STATE.try_get(&ctx).unwrap(), &42);
        assert_eq!(
            STATE.with(&ctx, |value| (CheckState::Pass, Some(value.to_string()))),
            (CheckState::Pass, Some("42".to_string()))
        );
    }

    #[test]
    fn test_state_init_runs_once() {
        let ctx = Ctx::new();
        STATE.init(&ctx, || Ok::<u8, String>(1));
        STATE.init(&ctx, || Ok::<u8, String>(2));

        assert_eq!(STATE.try_get(&ctx).unwrap(), &1);
    }

    #[test]
    fn test_state_is_per_context() {
        let first = Ctx::new();
        let second = Ctx::new();
        STATE.init(&first, || Ok::<u8, String>(1));
        STATE.init(&second, || Ok::<u8, String>(2));

        assert_eq!(STATE.try_get(&first).unwrap(), &1);
        assert_eq!(STATE.try_get(&second).unwrap(), &2);
    }
}
