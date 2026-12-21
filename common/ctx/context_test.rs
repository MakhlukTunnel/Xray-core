#[cfg(test)]
mod tests {
    use super::super::context::*;

    #[test]
    fn test_context_id() {
        let ctx = Context::new();
        assert_eq!(id_from_context(&ctx), 0);

        let ctx2 = context_with_id(&ctx, 42);
        assert_eq!(id_from_context(&ctx2), 42);

        ctx.with_id(100);
        assert_eq!(id_from_context(&ctx), 100);
    }

    #[tokio::test]
    async fn test_session_id_task_local() {
        assert_eq!(current_session_id(), 0);
        let id = scope_session_id(424242, async {
            // Spawned subtasks keep the ID only via the helper.
            let plain = tokio::spawn(async { current_session_id() }).await.unwrap();
            assert_eq!(plain, 0);
            let kept = spawn_with_session_id(async { current_session_id() })
                .await
                .unwrap();
            assert_eq!(kept, 424242);
            current_session_id()
        })
        .await;
        assert_eq!(id, 424242);
        assert_eq!(current_session_id(), 0);
        assert_ne!(crate::common::session::new_id(), 0);
    }
}
