//! Background task listing, polling and cancellation routes.

use super::*;

pub(super) async fn api_list_tasks(State(state): State<Arc<DaemonState>>) -> impl IntoResponse {
    ok_json(state.tasks.list_tasks())
}

pub(super) async fn api_get_task(
    State(state): State<Arc<DaemonState>>,
    AxumPath(task_id): AxumPath<String>,
) -> impl IntoResponse {
    match state.tasks.get_task(&task_id) {
        Some(status) => ok_json(status),
        None => not_found_json(format!("Task '{task_id}' not found")),
    }
}

pub(super) async fn api_cancel_task(
    State(state): State<Arc<DaemonState>>,
    AxumPath(task_id): AxumPath<String>,
) -> impl IntoResponse {
    match state.tasks.cancel_task(&task_id) {
        Some(status) => ok_json(status),
        None => not_found_json(format!("Task '{task_id}' not found")),
    }
}
