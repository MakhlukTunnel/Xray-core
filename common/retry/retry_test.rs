#[cfg(test)]
mod tests {
    use super::super::retry::*;
    use crate::common::errors::{Error, Result};
    use std::time::Instant;

    fn error_test_only() -> Error {
        Error::Other("this is a fake error".into())
    }

    #[test]
    fn test_no_retry() {
        let err = timed(10, 1000).on(|| Ok(()));
        assert!(err.is_ok());
    }

    #[test]
    fn test_retry_once() {
        let mut called = 0;
        let err = timed(10, 1).on(|| {
            if called == 0 {
                called += 1;
                Err(error_test_only())
            } else {
                Ok(())
            }
        });
        assert!(err.is_ok());
        assert_eq!(called, 1);
    }

    #[test]
    fn test_retry_multiple() {
        let mut called = 0;
        let err = timed(10, 1).on(|| {
            if called < 5 {
                called += 1;
                Err(error_test_only())
            } else {
                Ok(())
            }
        });
        assert!(err.is_ok());
        assert_eq!(called, 5);
    }

    #[test]
    fn test_retry_exhausted() {
        let start = Instant::now();
        let mut called = 0;
        let err = timed(2, 1).on(|| {
            called += 1;
            Err(error_test_only())
        });
        assert!(err.is_err());
        assert_eq!(called, 2);
        assert!(start.elapsed().as_millis() >= 2);
        assert_eq!(
            err.unwrap_err().root_cause().to_string(),
            "common/retry: all retry attempts failed"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn exhausted_backoff_includes_last_delay_and_groups_adjacent_errors() {
        let start = tokio::time::Instant::now();
        let mut offsets = Vec::new();
        let retry = exponential_backoff(5, 100);
        let mut messages = ["a", "a", "b", "b", "a"].into_iter();
        let result: Result<()> = retry
            .on_async(|| {
                offsets.push(start.elapsed().as_millis());
                std::future::ready(Err(Error::Message(messages.next().unwrap().into())))
            })
            .await;
        assert_eq!(offsets, [0, 0, 100, 300, 600]);
        assert_eq!(start.elapsed().as_millis(), 1000);
        assert_eq!(
            result.unwrap_err().to_string(),
            "common/retry: [a b a] > common/retry: all retry attempts failed"
        );

        let mut failures = 1;
        retry
            .on_async(|| {
                std::future::ready(if failures > 0 {
                    failures -= 1;
                    Err(error_test_only())
                } else {
                    Ok(())
                })
            })
            .await
            .unwrap();
        assert_eq!(start.elapsed().as_millis(), 1500);
    }

    #[tokio::test]
    async fn test_exponential_backoff_async() {
        let start = Instant::now();
        let mut called = 0;
        let res: Result<i32> = exponential_backoff(3, 2)
            .on_async(|| {
                called += 1;
                async move {
                    if called < 3 {
                        Err(error_test_only())
                    } else {
                        Ok(100)
                    }
                }
            })
            .await;
        assert_eq!(res.unwrap(), 100);
        assert!(start.elapsed().as_millis() >= 2);
    }
}
