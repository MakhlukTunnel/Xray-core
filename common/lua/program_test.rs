use super::program::Program;
use std::fs;
#[test]
fn sandbox_snapshot_and_independent_states() {
    let path = std::env::temp_dir().join(format!("{}.LuA", crate::common::uuid::Uuid::new_v4()));
    fs::write(
        &path,
        r#"
        assert(package==nil and io==nil and debug==nil and coroutine==nil and print==nil)
        assert(not load and not loadstring and not loadfile and not require('os').execute)
        assert(not string.dump and not math.randomseed and os.time and os.date)
        assert(require('_G')==_G and require('math')==math)
        assert(tostring({})=='<opaque>' and string.format('%s',{})=='<opaque>')
        assert(not pcall(require,'unknown') and not pcall(require,'io'))
        local ok,err=pcall(error,'foo 0xAB12')
        assert(not ok and string.find(err,'<address>'))
        local ok2,err2=xpcall(function() error('0Xbad') end,function(e) return e end)
        assert(not ok2 and string.find(err2,'<address>'))
        count=(count or 0)+1
    "#,
    )
    .unwrap();
    let snapshot = Program::compile(path.to_str().unwrap());
    fs::remove_file(path).unwrap();
    let program = snapshot.unwrap();
    for _ in 0..2 {
        let l = program.new_state(|_, _| Ok(()), |_| Ok(())).unwrap();
        assert_eq!(l.globals().get::<u32>("count").unwrap(), 1);
    }
}
#[test]
fn inline_and_non_lua_rejected() {
    for p in ["base64:dGVzdA==", "base64+gzip:dGVzdA==", "wrong.txt"] {
        assert!(Program::compile(p).is_err());
    }
}
