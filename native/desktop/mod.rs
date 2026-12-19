mod abi;

use serde_json::{json, Value};
use std::{
    sync::{
        mpsc::{self, Receiver, TryRecvError},
        Mutex,
    },
    time::Instant,
};
type Reply = Result<Value, String>;
struct Job {
    id: String,
    start: Instant,
    rx: Receiver<Reply>,
}
static JOB: Mutex<Option<Job>> = Mutex::new(None);
fn dispatch(op: &str, p: &Value) -> Reply {
    let mut slot = JOB.lock().map_err(|_| "worker unavailable")?;
    if op == "poll" {
        let job = slot
            .as_ref()
            .filter(|j| p["request"] == j.id)
            .ok_or("unknown request")?;
        let result = match job.rx.try_recv() {
            Ok(v) => v.map(|v| json!({"done":true,"value":v})),
            Err(TryRecvError::Empty) if job.start.elapsed().as_secs() < 600 => {
                return Ok(json!({"done":false}))
            }
            _ => Err("worker interrupted or timed out".into()),
        };
        *slot = None;
        return result;
    }
    if slot
        .as_ref()
        .is_some_and(|j| j.start.elapsed().as_secs() < 600)
    {
        return Err("busy".into());
    }
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let id = NEXT
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        .to_string();
    let (tx, rx) = mpsc::channel();
    let op = op.to_owned();
    let p = p.clone();
    std::thread::Builder::new()
        .spawn(move || {
            let _ = tx.send(perform(&op, &p).map_err(|e| e.to_string()));
        })
        .map_err(|_| "cannot spawn worker")?;
    *slot = Some(Job {
        id: id.clone(),
        rx,
        start: Instant::now(),
    });
    Ok(json!({"request":id}))
}
type Outcome<T = Value> = Result<T, Box<dyn std::error::Error>>;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as b64, Engine};
fn text<'a>(v: &'a Value) -> Outcome<&'a str> {
    Ok(v.as_str()
        .filter(|v| !v.is_empty() && v.len() <= 256 && !v.contains('\0'))
        .ok_or("invalid name")?)
}
fn perform(op: &str, p: &Value) -> Outcome {
    let create = match op {
        "register" => true,
        "authenticate" => false,
        _ => return Err("unknown operation".into()),
    };
    let domain =
        option_env!("SURFACE_PASSKEYS_RP_ID").ok_or("rebuild with SURFACE_PASSKEYS_RP_ID")?;
    if domain != text(if create { &p["rp"]["id"] } else { &p["rpId"] })?
        || !domain.contains('.')
        || !domain.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
    {
        return Err("untrusted relying party".into());
    }
    let challenge = p["challenge"].as_str().ok_or("missing challenge")?;
    if !(16..=1024).contains(&b64.decode(challenge)?.len()) {
        return Err("invalid challenge".into());
    }
    let mut client = serde_json::to_vec(
        &json!({"type":if create{"webauthn.create"}else{"webauthn.get"},"challenge":challenge,"origin":format!("https://{domain}"),"crossOrigin":false}),
    )?;
    let mut ids = Vec::new();
    if create {
        let user = b64.decode(text(&p["user"]["id"])?)?;
        if !(1..=64).contains(&user.len()) {
            return Err("bad user ID".into());
        }
        ids.push(user);
    } else {
        for item in p["allowCredentials"]
            .as_array()
            .filter(|v| v.len() <= 64)
            .ok_or("bad allow list")?
        {
            let id = b64.decode(item["id"].as_str().ok_or("missing credential")?)?;
            if !(1..=1023).contains(&id.len()) {
                return Err("bad credential".into());
            }
            ids.push(id);
        }
    }
    let (id, mut response) = platform(create, domain, p, &mut client, &mut ids)?;
    response["clientDataJSON"] = json!(b64.encode(client));
    Ok(
        json!({"id":id,"rawId":id,"type":"public-key","clientExtensionResults":{},"response":response}),
    )
}
unsafe fn bytes(ptr: *const u8, len: u32) -> Outcome<String> {
    if ptr.is_null() || len == 0 || len > 1024 * 1024 {
        return Err("invalid platform response".into());
    }
    Ok(b64.encode(std::slice::from_raw_parts(ptr, len as usize)))
}
#[cfg(windows)]
fn platform(
    create: bool,
    domain: &str,
    p: &Value,
    client: &mut [u8],
    ids: &mut [Vec<u8>],
) -> Outcome<(String, Value)> {
    use windows::{
        core::{HSTRING, PCWSTR},
        Win32::{Networking::WindowsWebServices::*, UI::WindowsAndMessaging::*},
    };
    let rp = HSTRING::from(domain);
    let data = WEBAUTHN_CLIENT_DATA {
        dwVersion: 1,
        cbClientDataJSON: client.len() as u32,
        pbClientDataJSON: client.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    unsafe {
        let hwnd = GetForegroundWindow();
        let mut pid = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if pid != std::process::id() {
            return Err("app must be foreground".into());
        }
        if create {
            let name = HSTRING::from(text(&p["rp"]["name"])?);
            let account = HSTRING::from(text(&p["user"]["name"])?);
            let display = HSTRING::from(text(&p["user"]["displayName"])?);
            let info = WEBAUTHN_RP_ENTITY_INFORMATION {
                dwVersion: 1,
                pwszId: PCWSTR(rp.as_ptr()),
                pwszName: PCWSTR(name.as_ptr()),
                ..Default::default()
            };
            let user = WEBAUTHN_USER_ENTITY_INFORMATION {
                dwVersion: 1,
                cbId: ids[0].len() as u32,
                pbId: ids[0].as_mut_ptr(),
                pwszName: PCWSTR(account.as_ptr()),
                pwszDisplayName: PCWSTR(display.as_ptr()),
                ..Default::default()
            };
            let mut alg = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
                dwVersion: 1,
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                lAlg: -7,
            };
            let params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
                cCredentialParameters: 1,
                pCredentialParameters: &mut alg,
            };
            let opts = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
                dwVersion: 1,
                dwTimeoutMilliseconds: 60000,
                bRequireResidentKey: true.into(),
                dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
                dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
                ..Default::default()
            };
            let raw = WebAuthNAuthenticatorMakeCredential(
                hwnd,
                &info,
                &user,
                &params,
                &data,
                Some(&opts),
            )?;
            let r = raw.as_ref().ok_or("invalid response")?;
            let id = bytes(r.pbCredentialId, r.cbCredentialId);
            let att = bytes(r.pbAttestationObject, r.cbAttestationObject);
            WebAuthNFreeCredentialAttestation(Some(raw));
            Ok((id?, json!({"attestationObject":att?})))
        } else {
            let mut allowed: Vec<_> = ids
                .iter_mut()
                .map(|id| WEBAUTHN_CREDENTIAL {
                    dwVersion: 1,
                    cbId: id.len() as u32,
                    pbId: id.as_mut_ptr(),
                    pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                })
                .collect();
            let opts = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
                dwVersion: 1,
                dwTimeoutMilliseconds: 60000,
                dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
                CredentialList: WEBAUTHN_CREDENTIALS {
                    cCredentials: allowed.len() as u32,
                    pCredentials: if allowed.is_empty() {
                        std::ptr::null_mut()
                    } else {
                        allowed.as_mut_ptr()
                    },
                },
                ..Default::default()
            };
            let raw = WebAuthNAuthenticatorGetAssertion(hwnd, &rp, &data, Some(&opts))?;
            let r = raw.as_ref().ok_or("invalid response")?;
            let id = bytes(r.Credential.pbId, r.Credential.cbId);
            let auth = bytes(r.pbAuthenticatorData, r.cbAuthenticatorData);
            let sig = bytes(r.pbSignature, r.cbSignature);
            let handle = (r.cbUserId > 0)
                .then(|| bytes(r.pbUserId, r.cbUserId))
                .transpose();
            WebAuthNFreeAssertion(raw);
            Ok((
                id?,
                json!({"authenticatorData":auth?,"signature":sig?,"userHandle":handle?}),
            ))
        }
    }
}
#[cfg(target_os = "linux")]
fn platform(
    create: bool,
    domain: &str,
    p: &Value,
    client: &mut [u8],
    ids: &mut [Vec<u8>],
) -> Outcome<(String, Value)> {
    use std::ffi::{c_char, CString};
    #[repr(C)]
    struct Blob {
        ptr: *const u8,
        len: usize,
    }
    extern "C" {
        fn key_call(
            create: i32,
            domain: *const c_char,
            names: *const *const c_char,
            client: *const u8,
            len: usize,
            ids: *const Blob,
            count: usize,
            output: *mut u8,
            sizes: *mut u32,
        ) -> i32;
    }
    let domain = CString::new(domain)?;
    let mut names = Vec::new();
    if create {
        for v in [
            &p["rp"]["name"],
            &p["user"]["name"],
            &p["user"]["displayName"],
        ] {
            names.push(CString::new(text(v)?)?);
        }
    }
    let refs: Vec<_> = names.iter().map(|s| s.as_ptr()).collect();
    let ids: Vec<_> = ids
        .iter()
        .map(|id| Blob {
            ptr: id.as_ptr(),
            len: id.len(),
        })
        .collect();
    let mut output = vec![0u8; 4 * 65536];
    let mut sizes = [0u32; 4];
    if unsafe {
        key_call(
            create as i32,
            domain.as_ptr(),
            refs.as_ptr(),
            client.as_ptr(),
            client.len(),
            ids.as_ptr(),
            ids.len(),
            output.as_mut_ptr(),
            sizes.as_mut_ptr(),
        )
    } != 0
    {
        return Err("FIDO2 operation failed or unavailable".into());
    }
    let field = |i: usize| unsafe { bytes(output[i * 65536..].as_ptr(), sizes[i]) };
    let id = field(0)?;
    if create {
        let mut auth = output[65536..65536 + sizes[1] as usize].to_vec();
        if auth.len() < 55 || auth[32] & 0x45 != 0x45 {
            return Err("invalid registration".into());
        }
        auth[37..53].fill(0);
        // CBOR none attestation: strip device-identifying attestation and AAGUID.
        let mut att = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x59".to_vec();
        att.extend((auth.len() as u16).to_be_bytes());
        att.extend(auth);
        Ok((id, json!({"attestationObject":b64.encode(att)})))
    } else {
        if sizes[1] < 37 || output[65536 + 32] & 5 != 5 {
            return Err("verification required".into());
        }
        Ok((
            id,
            json!({"authenticatorData":field(1)?,"signature":field(2)?,"userHandle":(sizes[3]>0).then(||field(3)).transpose()?}),
        ))
    }
}
#[test]
fn reject_bad_input() {
    assert!(perform("register", &json!({})).is_err());
}
