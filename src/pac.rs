//! The journal and both settings commit together. Never reconstruct an old
//! value from display text: REG_EXPAND_SZ, zero-length and absent differ.
use std::{
    io,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::*,
    Networking::WinInet::*,
    Storage::FileSystem::{CommitTransaction, CreateTransaction},
    System::Registry::*,
};

const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const JOURNAL: &str = "SteamSNIProxy.Recovery.v1";
const FIELDS: [&str; 2] = ["AutoConfigURL", "ProxyEnable"];
type Value = Option<(u32, Vec<u8>)>;
type Pair = [Value; 2];

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
fn desired(url: &str) -> Pair {
    [
        Some((
            REG_SZ,
            wide(url).into_iter().flat_map(u16::to_le_bytes).collect(),
        )),
        Some((REG_DWORD, vec![0; 4])),
    ]
}
fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}
struct Transaction(HANDLE, HKEY);
impl Drop for Transaction {
    fn drop(&mut self) {
        unsafe {
            if !self.1.is_null() {
                RegCloseKey(self.1);
            }
            CloseHandle(self.0);
        }
    }
}
impl Transaction {
    fn open() -> io::Result<Self> {
        unsafe {
            let t = CreateTransaction(null_mut(), null_mut(), 0, 0, 0, 5000, null());
            if t == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            let mut tx = Self(t, null_mut());
            check(RegOpenKeyTransactedW(
                HKEY_CURRENT_USER,
                wide(KEY).as_ptr(),
                0,
                KEY_QUERY_VALUE | KEY_SET_VALUE,
                &mut tx.1,
                t,
                null(),
            ))?;
            Ok(tx)
        }
    }
    fn read(&self, name: &str) -> io::Result<Value> {
        let name = wide(name);
        let mut size = 0;
        let mut kind = 0;
        unsafe {
            let code = RegQueryValueExW(
                self.1,
                name.as_ptr(),
                null(),
                &mut kind,
                null_mut(),
                &mut size,
            );
            if code == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            check(code)?;
            if size > 262144 {
                return Err(io::Error::other("oversize registry value"));
            }
            let mut data = vec![0; size as usize];
            check(RegQueryValueExW(
                self.1,
                name.as_ptr(),
                null(),
                &mut kind,
                data.as_mut_ptr(),
                &mut size,
            ))?;
            data.truncate(size as usize);
            Ok(Some((kind, data)))
        }
    }
    fn write(&self, name: &str, v: &Value) -> io::Result<()> {
        if self.read(name)? == *v {
            return Ok(());
        }
        let n = wide(name);
        unsafe {
            check(match v {
                Some((ty, b)) => {
                    RegSetValueExW(self.1, n.as_ptr(), 0, *ty, b.as_ptr(), b.len() as u32)
                }
                None => RegDeleteValueW(self.1, n.as_ptr()),
            })?
        }
        if self.read(name)? != *v {
            return Err(io::Error::other("registry verification failed"));
        }
        Ok(())
    }
    fn current(&self) -> io::Result<Pair> {
        Ok([self.read(FIELDS[0])?, self.read(FIELDS[1])?])
    }
    fn journal(&self) -> io::Result<Option<(Pair, Pair)>> {
        match self.read(JOURNAL)? {
            None => Ok(None),
            Some((REG_BINARY, b)) => decode(&b)
                .map(Some)
                .ok_or_else(|| io::Error::other("corrupt recovery data")),
            _ => Err(io::Error::other("invalid recovery type")),
        }
    }
    fn commit(self) -> io::Result<()> {
        unsafe {
            if CommitTransaction(self.0) == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}
fn encode(old: &Pair, new: &Pair) -> Value {
    let mut b = vec![];
    for v in old.iter().chain(new) {
        if let Some((ty, data)) = v {
            b.extend(ty.to_le_bytes());
            b.extend((data.len() as u32).to_le_bytes());
            b.extend(data)
        } else {
            b.extend(u32::MAX.to_le_bytes())
        }
    }
    Some((REG_BINARY, b))
}
fn decode(mut b: &[u8]) -> Option<(Pair, Pair)> {
    fn num(b: &mut &[u8]) -> Option<u32> {
        Some(u32::from_le_bytes(b.split_off(..4)?.try_into().ok()?))
    }
    let mut vals = [None, None, None, None];
    for v in &mut vals {
        let ty = num(&mut b)?;
        if ty != u32::MAX {
            let len = num(&mut b)? as usize;
            *v = Some((ty, b.split_off(..len)?.to_vec()))
        }
    }
    let [a, d, x, y] = vals;
    b.is_empty().then_some(([a, d], [x, y]))
}
fn notify() -> io::Result<()> {
    for flag in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
        if unsafe { InternetSetOptionW(null_mut(), flag, null(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
pub fn status() -> io::Result<&'static str> {
    let tx = Transaction::open()?;
    let current = tx.current()?;
    Ok(match tx.journal()? {
        Some((_, expected)) if current == expected => "installed and owned",
        Some(_) => "external edit detected; recovery pending",
        None if current[0].is_some() => "configured outside this instance",
        None => "not installed",
    })
}
pub fn owned() -> io::Result<bool> {
    let tx = Transaction::open()?;
    Ok(match tx.journal()? {
        Some((_, expected)) => tx.current()? == expected,
        None => false,
    })
}
pub fn install(refresh: bool) -> Result<(), String> {
    let run = || -> io::Result<()> {
        let tx = Transaction::open()?;
        let current = tx.current()?;
        let old = match tx.journal()? {
            None if !refresh => current,
            Some((old, expected)) if refresh && expected == current => old,
            _ => {
                return Err(io::Error::other(
                    "proxy ownership changed; stop and check Windows settings",
                ))
            }
        };
        let next = desired(&crate::next_pac_url());
        tx.write(JOURNAL, &encode(&old, &next))?;
        for (name, val) in FIELDS.iter().zip(&next) {
            tx.write(name, val)?
        }
        tx.commit()
    };
    run().map_err(|e| format!("PAC transaction: {e}"))?;
    if let Err(e) = notify().and_then(|_| {
        if owned()? {
            Ok(())
        } else {
            Err(io::Error::other("PAC lost ownership"))
        }
    }) {
        let rollback = restore();
        return Err(format!("PAC activation: {e}; recovery: {rollback:?}"));
    }
    Ok(())
}
fn restored(mut current: Pair, old: Pair, expected: Pair) -> Pair {
    for ((v, orig), own) in current.iter_mut().zip(old).zip(expected) {
        if *v == own {
            *v = orig
        }
    }
    current
}
pub fn restore() -> Result<bool, String> {
    fn run() -> io::Result<bool> {
        let tx = Transaction::open()?;
        let Some((old, expected)) = tx.journal()? else {
            return Ok(false);
        };
        let now = tx.current()?;
        let changed = now != expected;
        let target = restored(now, old, expected);
        for (name, val) in FIELDS.iter().zip(&target) {
            tx.write(name, val)?
        }
        tx.write(JOURNAL, &None)?;
        tx.commit()?;
        notify()?;
        Ok(changed)
    }
    run().map_err(|e| format!("PAC recovery: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_preserves_absence_types_and_external_edits() {
        let old = [None, Some((REG_BINARY, vec![]))];
        let expected = desired("test");
        let (_, data) = encode(&old, &expected).unwrap();
        assert_eq!(decode(&data), Some((old.clone(), expected.clone())));
        for i in 0..data.len() {
            assert!(decode(&data[..i]).is_none())
        }
        assert_eq!(
            restored(expected.clone(), old.clone(), expected.clone()),
            old
        );
        let external = desired("external");
        assert_eq!(
            restored(external.clone(), old.clone(), expected),
            [external[0].clone(), old[1].clone()]
        );
    }
}
