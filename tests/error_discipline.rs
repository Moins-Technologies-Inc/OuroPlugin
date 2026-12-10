//! Error-discipline guard check for `ouro-plugin` (CORE-008, CORE-011).

#[test]
fn crate_passes_error_discipline_guard() {
    ouro_test::discipline::check_crate!();
}
