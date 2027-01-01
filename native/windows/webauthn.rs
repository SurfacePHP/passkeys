//! Load the optional Windows WebAuthn API from the Windows system directory.
//! Keep the library alive for the entire operation, including cancellation.
use windows::{
    core::{s, w, GUID, HRESULT, PCWSTR},
    Win32::{
        Foundation::{FreeLibrary, HMODULE, HWND},
        Networking::WindowsWebServices::*,
        System::LibraryLoader::{GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32},
    },
};

const UNAVAILABLE: &str = "Windows WebAuthn unavailable";

type Make = unsafe extern "system" fn(
    HWND,
    *const WEBAUTHN_RP_ENTITY_INFORMATION,
    *const WEBAUTHN_USER_ENTITY_INFORMATION,
    *const WEBAUTHN_COSE_CREDENTIAL_PARAMETERS,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS,
    *mut *mut WEBAUTHN_CREDENTIAL_ATTESTATION,
) -> HRESULT;
type Get = unsafe extern "system" fn(
    HWND,
    PCWSTR,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    *mut *mut WEBAUTHN_ASSERTION,
) -> HRESULT;
type FreeCredential = unsafe extern "system" fn(*const WEBAUTHN_CREDENTIAL_ATTESTATION);
type FreeAssertion = unsafe extern "system" fn(*const WEBAUTHN_ASSERTION);
type NewId = unsafe extern "system" fn(*mut GUID) -> HRESULT;
pub(super) type Cancel = unsafe extern "system" fn(*const GUID) -> HRESULT;

struct Library(HMODULE);
impl Drop for Library {
    fn drop(&mut self) {
        unsafe {
            let _ = FreeLibrary(self.0);
        }
    }
}

pub(super) struct Api {
    _library: Library,
    pub make: Make,
    pub get: Get,
    pub free_credential: FreeCredential,
    pub free_assertion: FreeAssertion,
    pub new_id: NewId,
    pub cancel: Cancel,
}

impl Api {
    pub fn load() -> Result<Self, &'static str> {
        // Each signature matches the Windows SDK webauthn.h entry of the same
        // name. Resolve all six functions before starting the system prompt.
        unsafe {
            let library = Library(
                LoadLibraryExW(w!("webauthn.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
                    .map_err(|_| UNAVAILABLE)?,
            );
            macro_rules! symbol {
                ($name:literal, $ty:ty) => {
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(
                        GetProcAddress(library.0, s!($name)).ok_or(UNAVAILABLE)?,
                    )
                };
            }
            Ok(Self {
                make: symbol!("WebAuthNAuthenticatorMakeCredential", Make),
                get: symbol!("WebAuthNAuthenticatorGetAssertion", Get),
                free_credential: symbol!("WebAuthNFreeCredentialAttestation", FreeCredential),
                free_assertion: symbol!("WebAuthNFreeAssertion", FreeAssertion),
                new_id: symbol!("WebAuthNGetCancellationId", NewId),
                cancel: symbol!("WebAuthNCancelCurrentOperation", Cancel),
                _library: library,
            })
        }
    }
}
