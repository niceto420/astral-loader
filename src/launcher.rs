use directories::ProjectDirs;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

pub enum LaunchOutcome {
    Running(Child),
    TokenOnly(String),
}

pub fn loader_data_dir() -> PathBuf {
    if let Some(dirs) = ProjectDirs::from("cc", "astralclient", "AstralLoader") {
        let path = dirs.data_local_dir().to_path_buf();
        let _ = fs::create_dir_all(&path);
        return path;
    }
    let fallback = std::env::temp_dir().join("astral-loader");
    let _ = fs::create_dir_all(&fallback);
    fallback
}

/// Writes the single-use launch token to a private temp file (NOT passed as a JVM CLI arg)
/// and launches the client process with ASTRAL_LAUNCH_TOKEN_FILE and ASTRAL_BACKEND_URL in env.
pub fn launch_client(
    launch_token: &str,
    backend_url: &str,
    astral_project_dir: &str,
) -> Result<LaunchOutcome, String> {
    let data_dir = loader_data_dir();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let token_file = data_dir.join(format!("lt_{}_{}.tmp", std::process::id(), nonce));
    fs::write(&token_file, launch_token)
        .map_err(|e| format!("Failed writing launch token file: {e}"))?;

    let project_path = Path::new(astral_project_dir.trim());
    let gradlew = project_path.join("gradlew.bat");

    if gradlew.exists() {
        let mut cmd = Command::new(&gradlew);
        cmd.arg("runClient")
            .current_dir(project_path)
            .env("ASTRAL_LAUNCH_TOKEN_FILE", &token_file)
            .env("ASTRAL_BACKEND_URL", backend_url.trim());

        // Prefer JDK 25 for Gradle + Minecraft 26.3 if installed
        if let Some(jdk25) = detect_jdk25() {
            cmd.env("JAVA_HOME", jdk25);
        }

        // Redirect output to a log file so Gradle/JVM never blocks on a pipe
        let log_path = data_dir.join("last_launch.log");
        if let Ok(log_file) = File::create(&log_path) {
            if let Ok(err_file) = log_file.try_clone() {
                cmd.stdout(Stdio::from(log_file))
                    .stderr(Stdio::from(err_file));
            }
        }

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let child = cmd
            .spawn()
            .map_err(|e| format!("Failed to start Astral client: {e}"))?;
        Ok(LaunchOutcome::Running(child))
    } else {
        // Fallback: keep token file ready so user can test with any custom launcher
        Ok(LaunchOutcome::TokenOnly(format!(
            "Token ready (gradlew.bat not found in {}). Set ASTRAL_LAUNCH_TOKEN_FILE={}",
            project_path.display(),
            token_file.display()
        )))
    }
}

fn detect_jdk25() -> Option<PathBuf> {
    if let Ok(existing) = std::env::var("JAVA_HOME") {
        if existing.contains("25") && Path::new(&existing).exists() {
            return Some(PathBuf::from(existing));
        }
    }
    for base in [
        r"C:\Program Files\Eclipse Adoptium",
        r"C:\Program Files\Java",
    ] {
        if let Ok(entries) = fs::read_dir(base) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("jdk-25") && entry.path().is_dir() {
                    return Some(entry.path());
                }
            }
        }
    }
    None
}
