use super::*;
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;

#[test]
fn desktop_token_has_no_package_identity() {
    // SAFETY: null is the documented no-package case.
    assert_eq!(unsafe { package_sid_text(null_mut()) }.unwrap(), None);
}

#[test]
fn package_sid_round_trips_without_truncation_or_substitution() {
    // A synthetic package SID keeps this test independent of the runner's token.
    let expected = "S-1-15-2-1234567890-2345678901-3456789012-42-7-90123-4294967295";
    let wide: Vec<_> = expected.encode_utf16().chain(Some(0)).collect();
    let mut sid = null_mut();
    // SAFETY: wide is terminated and sid is a writable output pointer.
    let converted = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut sid) };
    assert_ne!(converted, 0, "{}", io::Error::last_os_error());
    // SAFETY: the successful conversion allocated the SID. Free it once,
    // after obtaining the owned text and before checking the result.
    let result = unsafe {
        let value = package_sid_text(sid);
        LocalFree(sid);
        value
    };
    assert_eq!(result.unwrap().as_deref(), Some(expected));
}

#[test]
fn token_query_failure_is_not_a_desktop_identity() {
    let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
    let error = token_app_container_sid(file.as_handle()).unwrap_err();
    assert!(error.raw_os_error().is_some());
}
