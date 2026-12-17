//! GUIDE masaüstü kitaplığı: UI'sız katmanlar (worker = ağ/dosya işleri, logic = etiket/doğrulama).
//! The egui binary (`main.rs`) and the A8 acceptance case `D01` (tests/system) drive the same
//! `worker::Worker` through `worker::Cmd` / `worker::Evt`.

pub mod logic;
pub mod worker;
