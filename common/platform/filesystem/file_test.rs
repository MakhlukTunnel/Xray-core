use super::file::resolve_lua_file;
use std::{env, fs, process::Command};
#[test]
fn lua_file_search_order() {
    let exe = env::current_exe().unwrap();
    if let Ok(name) = env::var("XRAY_TEST_LUA_FILENAME") {
        let cwd = env::current_dir().unwrap();
        let paths = [
            cwd.join("confdir").join(&name),
            cwd.join("config").join(&name),
            cwd.join(&name),
            exe.with_file_name(&name),
        ];
        let canon =
            |p: &std::path::Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        assert_eq!(
            canon(&resolve_lua_file(paths[2].to_str().unwrap()).unwrap()),
            canon(&paths[2])
        );
        for path in paths {
            assert_eq!(canon(&resolve_lua_file(&name).unwrap()), canon(&path));
            fs::remove_file(path).unwrap();
        }
        assert!(resolve_lua_file(&name).is_err());
        return;
    }
    let id = crate::common::uuid::Uuid::new_v4();
    let name = format!("{id}.lua");
    let dir = env::temp_dir().join(id.to_string());
    fs::create_dir(&dir).unwrap();
    for root in [
        dir.join("confdir"),
        dir.join("config"),
        dir.clone(),
        exe.parent().unwrap().to_path_buf(),
    ] {
        fs::create_dir_all(&root).unwrap();
        fs::File::create_new(root.join(&name)).unwrap();
    }
    let output = Command::new(&exe)
        .current_dir(&dir)
        .env("XRAY_TEST_LUA_FILENAME", &name)
        .env("xray.location.confdir", dir.join("confdir"))
        .env("xray.location.config", dir.join("config"))
        .args(["--exact", std::thread::current().name().unwrap()])
        .output()
        .unwrap();
    let _ = fs::remove_file(exe.with_file_name(name));
    fs::remove_dir_all(dir).unwrap();
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{output:?}"
    );
}
