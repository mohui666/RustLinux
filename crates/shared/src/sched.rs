// As in early Linux, a task which slept retains half of its remaining budget
// on a refill. A tie goes to the last slot in the task table.
#[derive(Clone, Copy, Default)]
pub struct Budget {
    pub runnable: bool,
    pub counter: u16,
    pub priority: u16,
}

pub fn choose(tasks: &mut [Budget]) -> Option<usize> {
    loop {
        let (i, best) = tasks
            .iter()
            .enumerate()
            .filter(|(_, t)| t.runnable && t.priority > 0)
            .max_by_key(|(_, t)| t.counter)?;
        if best.counter > 0 {
            return Some(i);
        }
        for t in &mut *tasks {
            t.counter = (t.counter / 2).saturating_add(t.priority);
        }
    }
}
