//! OSes without the background service (Linux): the app elevates itself instead.

const MSG: &str = "the TUN service is not available on this OS";

pub fn is_installed() -> bool {
    false
}
pub async fn connect() -> std::io::Result<tokio::io::DuplexStream> {
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, MSG))
}
pub fn current_user() -> Result<String, String> {
    Err(MSG.into())
}
pub fn run_elevated(_args: &[&str]) -> Result<(), String> {
    Err(MSG.into())
}
pub fn install_elevated(_user: &str) -> Result<(), String> {
    Err(MSG.into())
}
pub fn uninstall_elevated() -> Result<(), String> {
    Err(MSG.into())
}
pub fn run_service() -> Result<(), String> {
    Err(MSG.into())
}
