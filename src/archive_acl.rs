//! File-level NTFS accidental-deletion protection. Scope: ordinary direct
//! file operations. Never changes parent ACLs, ownership or privileges.
//! Not a security boundary against administrators, parent deletion or
//! APIs that exercise FILE_DELETE_CHILD and ignore readonly.
use crate::{password_store,win_fs};
use std::{fs::{File,OpenOptions},io,os::windows::{fs::OpenOptionsExt,io::AsRawHandle},path::Path,ptr::null_mut};
use windows_sys::Win32::{
    Foundation::{HANDLE,LocalFree},
    Security::{ACL,GetSecurityDescriptorControl,Authorization::{GetSecurityInfo,SetSecurityInfo,SE_FILE_OBJECT}},
    Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION,GetFileInformationByHandle,GetVolumeInformationByHandleW}
};
const MAGIC:&[u8]=b"FileLock-ACL-1\0";
// Everyone: DELETE | WRITE_DATA | APPEND_DATA | WRITE_EA | WRITE_ATTRIBUTES.
// The previous mask remains recognizable for safe recovery of existing records.
const DENY:[u8;20]=[1,0,20,0,0x16,1,1,0,1,1,0,0,0,0,0,1,0,0,0,0];
const OLD_DENY:[u8;20]=[1,0,20,0,6,0,1,0,1,1,0,0,0,0,0,1,0,0,0,0];
fn bad(s:&str)->io::Error{io::Error::new(io::ErrorKind::InvalidData,s)}
fn handle(f:&File)->HANDLE{f.as_raw_handle() as HANDLE}
fn info(f:&File)->io::Result<BY_HANDLE_FILE_INFORMATION>{unsafe{
    let mut i=std::mem::zeroed();
    if GetFileInformationByHandle(handle(f),&mut i)==0{return Err(io::Error::last_os_error());}Ok(i)
}}
pub(crate) fn identity(f:&File)->io::Result<String>{
    let i=info(f)?;
    Ok([i.dwVolumeSerialNumber,i.nFileIndexHigh,i.nFileIndexLow,i.ftCreationTime.dwHighDateTime,i.ftCreationTime.dwLowDateTime].iter().map(|n|format!("{n:08x}")).collect())
}
fn ntfs(f:&File)->io::Result<bool>{unsafe{
    let mut name=[0u16;64];let mut flags=0;
    if GetVolumeInformationByHandleW(handle(f),null_mut(),0,null_mut(),null_mut(),&mut flags,name.as_mut_ptr(),name.len()as u32)==0{return Err(io::Error::last_os_error());}
    let n=name.iter().position(|x|*x==0).unwrap_or(name.len());
    Ok(String::from_utf16_lossy(&name[..n]).eq_ignore_ascii_case("NTFS")&&flags&8!=0)
}}
#[derive(Clone,Debug,PartialEq,Eq)]
struct State{acl:Vec<u8>,protected:bool,readonly:bool}
fn aces(bytes:&[u8])->io::Result<Vec<&[u8]>>{
    if bytes.len()<8||!matches!(bytes[0],2|4)||u16::from_le_bytes([bytes[2],bytes[3]])as usize!=bytes.len(){return Err(bad("ACL không hợp lệ"));}
    let count=u16::from_le_bytes([bytes[4],bytes[5]])as usize;let mut pos=8;let mut out=Vec::new();
    for _ in 0..count{
        if pos+4>bytes.len(){return Err(bad("ACE bị cắt"));}
        let n=u16::from_le_bytes([bytes[pos+2],bytes[pos+3]])as usize;
        if n<4||n%4!=0||pos+n>bytes.len(){return Err(bad("ACE không hợp lệ"));}
        out.push(&bytes[pos..pos+n]);pos+=n;
    }Ok(out)
}
fn same_acl(a:&State,b:&State)->io::Result<bool>{
    if a.protected!=b.protected{return Ok(false);}
    let aa=aces(&a.acl)?;let bb=aces(&b.acl)?;
    if aa.len()!=bb.len(){return Ok(false);}
    // Windows may convert inherited ACEs into explicit ACEs when disabling
    // inheritance. On a protected file DACL this marker does not change
    // effective access. Compare every other byte, including order and mask.
    Ok(aa.iter().zip(bb.iter()).all(|(x,y)|{
        x.len()==y.len()&&x[0]==y[0]&&
        (if a.protected{x[1]&!0x10==y[1]&!0x10}else{x[1]==y[1]})&&x[2..]==y[2..]
    }))
}
fn same(a:&State,b:&State)->io::Result<bool>{Ok(a.readonly==b.readonly&&same_acl(a,b)?)}
fn difference(actual:&State,expected:&State)->String{
    format!("protected={}/{}, readonly={}/{}, ACE count={}/{}",actual.protected,expected.protected,actual.readonly,expected.readonly,aces(&actual.acl).map(|a|a.len()).unwrap_or(0),aces(&expected.acl).map(|a|a.len()).unwrap_or(0))
}
fn with_deny(old:&State)->io::Result<State>{
    let entries=aces(&old.acl)?;
    if entries.iter().any(|a|*a==DENY.as_slice()||*a==OLD_DENY.as_slice()){return Err(bad("ACL đã có ACE bảo vệ nhưng không có hồ sơ tương ứng"));}
    let size=8+DENY.len()+entries.iter().map(|e|e.len()).sum::<usize>();
    if size>u16::MAX as usize||entries.len()>=u16::MAX as usize{return Err(bad("ACL quá lớn"));}
    let mut acl=vec![old.acl[0],0,0,0,0,0,0,0];
    acl[2..4].copy_from_slice(&(size as u16).to_le_bytes());acl[4..6].copy_from_slice(&((entries.len()+1)as u16).to_le_bytes());
    acl.extend_from_slice(&DENY);
    for ace in entries{
        let start=acl.len();acl.extend_from_slice(ace);
        // Preserve the existing permission as explicit on the protected file.
        acl[start+1]&=!0x10;
    }
    Ok(State{acl,protected:true,readonly:true})
}
fn read_state(f:&File)->io::Result<State>{unsafe{
    let mut acl:*mut ACL=null_mut();let mut sd=null_mut();
    let rc=GetSecurityInfo(handle(f),SE_FILE_OBJECT,4,null_mut(),null_mut(),&mut acl,null_mut(),&mut sd);
    struct Free(*mut std::ffi::c_void);impl Drop for Free{fn drop(&mut self){if !self.0.is_null(){unsafe{LocalFree(self.0);}}}}
    let _sd=Free(sd);
    if rc!=0{return Err(io::Error::from_raw_os_error(rc as i32));}
    if acl.is_null(){return Err(bad("Không thay đổi NULL DACL"));}
    let n=(*acl).AclSize as usize;if n<8{return Err(bad("ACL không hợp lệ"));}
    let bytes=std::slice::from_raw_parts(acl.cast::<u8>(),n).to_vec();aces(&bytes)?;
    let mut control=0;let mut revision=0;
    if GetSecurityDescriptorControl(sd,&mut control,&mut revision)==0{return Err(io::Error::last_os_error());}
    Ok(State{acl:bytes,protected:control&0x1000!=0,readonly:f.metadata()?.permissions().readonly()})
}}
fn set_acl(f:&File,state:&State)->io::Result<()>{unsafe{
    aces(&state.acl)?;
    // SetSecurityInfo requires an aligned ACL pointer.
    let mut words=vec![0u32;state.acl.len().div_ceil(4)];
    std::ptr::copy_nonoverlapping(state.acl.as_ptr(),words.as_mut_ptr().cast::<u8>(),state.acl.len());
    let rc=SetSecurityInfo(handle(f),SE_FILE_OBJECT,4|if state.protected{0x80000000}else{0x20000000},null_mut(),null_mut(),words.as_ptr().cast(),null_mut());
    if rc!=0{return Err(io::Error::from_raw_os_error(rc as i32));}
    Ok(())
}}
fn set_readonly(f:&File,value:bool)->io::Result<()>{
    let mut perms=f.metadata()?.permissions();perms.set_readonly(value);f.set_permissions(perms)
}
fn record(id:&str,old:&State,new:&State)->Vec<u8>{
    let mut b=MAGIC.to_vec();b.extend_from_slice(id.as_bytes());
    for s in [old,new]{b.push(u8::from(s.protected));b.push(u8::from(s.readonly));b.extend_from_slice(&(s.acl.len()as u32).to_le_bytes());b.extend_from_slice(&s.acl);}b
}
fn decode(id:&str,b:&[u8])->io::Result<(State,State)>{
    let mut b=b.strip_prefix(MAGIC).and_then(|b|b.strip_prefix(id.as_bytes())).ok_or_else(||bad("Hồ sơ ACL sai nhận dạng"))?;
    fn take(b:&mut &[u8])->io::Result<State>{
        if b.len()<6||b[0]>1||b[1]>1{return Err(bad("Hồ sơ ACL lỗi"));}
        let n=u32::from_le_bytes(b[2..6].try_into().unwrap())as usize;
        if n>65535||n>b.len()-6{return Err(bad("Hồ sơ ACL bị cắt"));}
        let s=State{protected:b[0]==1,readonly:b[1]==1,acl:b[6..6+n].to_vec()};aces(&s.acl)?;*b=&b[6+n..];Ok(s)
    }
    let old=take(&mut b)?;let new=take(&mut b)?;if !b.is_empty()||!new.protected||!new.readonly||!aces(&new.acl)?.first().is_some_and(|a|*a==DENY.as_slice()||*a==OLD_DENY.as_slice()){return Err(bad("Hồ sơ ACL sai định dạng"));}Ok((old,new))
}
fn metadata(path:&Path,held:&File)->io::Result<File>{
    // Only metadata access, compatible with the held no-write/no-delete read handle.
    let f=OpenOptions::new().access_mode(0x60080).share_mode(7).custom_flags(0x00200000).open(path)?;
    win_fs::inspect_file(&f)?;
    if identity(&f)?!=identity(held)?{return Err(bad("Nhận dạng archive đã thay đổi"));}
    Ok(f)
}
fn attributes(path:&Path,held:&File)->io::Result<File>{
    let f=OpenOptions::new().access_mode(0x180).share_mode(7).custom_flags(0x00200000).open(path)?;
    if identity(&f)?!=identity(held)?{return Err(bad("Nhận dạng archive đã thay đổi"));}
    Ok(f)
}
/// Check an already opened file against its own stored protection record.
/// This checks protection metadata, not the password or ciphertext integrity.
pub(crate) fn recorded_protection(held:&File)->io::Result<bool>{
    if !ntfs(held)?{return Ok(false);}
    let id=identity(held)?;
    let Some(b)=password_store::load_acl(&id)? else{return Ok(false);};
    let (_,expected)=decode(&id,&b)?;
    same(&read_state(held)?,&expected)
}
pub(crate) fn protect(path:&Path,held:&File)->io::Result<()>{
    if !ntfs(held)?{return Ok(());} // non-NTFS: session-only protection
    let m=metadata(path,held)?;let id=identity(held)?;let current=read_state(&m)?;
    let (old,new)=match password_store::load_acl(&id)?{
        Some(b)=>{let (old,new)=decode(&id,&b)?;if same(&current,&new)?{return Ok(());}if !same_acl(&current,&old)?&&!same_acl(&current,&new)?{return Err(bad("ACL đã thay đổi; giữ nguyên nguồn"));}(old,new)},
        None=>{let new=with_deny(&current)?;password_store::save_acl(&id,&record(&id,&current,&new))?;(current.clone(),new)}
    };
    // If a previous attempt applied DACL before readonly, restore only
    // the recorded ACL first so the attribute handle can be opened again.
    if same_acl(&current,&new)?{set_acl(&m,&old)?;}
    let attr=attributes(path,held)?;
    let result=(||{
        set_readonly(&attr,new.readonly)?;
        set_acl(&m,&new)?;
        let actual=read_state(&m)?;
        // Refuse unexpected Windows normalization rather than overwrite an
        // unrelated ACL; compare ACE contents rather than padding bytes.
        if !same(&actual,&new)?{return Err(io::Error::new(io::ErrorKind::InvalidData,format!("Windows không xác nhận ACL bảo vệ: {}",difference(&actual,&new))));}
        let check=metadata(path,held)?;if identity(&check)?!=id{return Err(bad("Không mở lại được metadata archive"));}
        Ok(())
    })();
    if result.is_err(){let _=set_acl(&m,&old);let _=set_readonly(&attr,old.readonly);}
    result
}
/// Best-effort rollback after an unsuccessful unlock. Only restore an
/// existing FileLock record for the exact original file identity; do not
/// create a new record or change a replacement file. Pin denies writes and
/// deletion while the original recorded ACL is being restored.
pub(crate) fn restore_after_failed_unlock(path:&Path,id:&str)->io::Result<bool>{
    if password_store::load_acl(id)?.is_none(){return Ok(false);}
    let held=win_fs::pin(path,false)?;
    if identity(&held)?!=id{return Err(bad("Archive thay thế; không thay đổi ACL"));}
    protect(path,&held)?;
    if !recorded_protection(&held)?{return Err(bad("Không xác nhận được ACL bảo vệ sau lỗi mở khóa"));}
    Ok(true)
}
/// Remove only FileLock's own recorded protection, after restore verification.
/// Unknown ACLs are left unchanged. Keep the record for interrupted recovery.
pub(crate) fn unprotect(path:&Path,held:&File)->io::Result<()>{
    if !ntfs(held)?{return Ok(());}
    let id=identity(held)?;
    let Some(b)=password_store::load_acl(&id)? else{return Ok(());};
    let (old,new)=decode(&id,&b)?;let m=metadata(path,held)?;let current=read_state(&m)?;
    if same(&current,&old)?{return Ok(());}
    if !same_acl(&current,&new)?&&!same_acl(&current,&old)?{return Err(bad("ACL không khớp hồ sơ FileLock; không tự thay đổi"));}
    // Restore the original ACL before requesting WRITE_ATTRIBUTES; the
    // protected file intentionally denies that right, even to its owner.
    set_acl(&m,&old)?;
    let attr=match attributes(path,held){
        Ok(f)=>f,Err(e)=>{let _=set_acl(&m,&new);return Err(e);}
    };
    let result=(||->io::Result<()>{
        set_readonly(&attr,old.readonly)?;
        let actual=read_state(&m)?;
        if !same(&actual,&old)?{return Err(io::Error::new(io::ErrorKind::InvalidData,format!("Không xác nhận được ACL gốc: {}",difference(&actual,&old))));}
        Ok(())
    })();
    if result.is_err(){let _=set_readonly(&attr,new.readonly);let _=set_acl(&m,&new);}
    result
}
#[cfg(test)]mod tests{
    use super::*;
    #[test]fn ntfs_protection_survives_handle_close(){
        let mut r=[0;16];openssl::rand::rand_bytes(&mut r).unwrap();
        let p=std::env::temp_dir().join(format!("filelock-acl-{}.lock",r.iter().map(|x|format!("{x:02x}")).collect::<String>()));
        let mut bytes=Vec::new();crate::crypto::encode_tar(&mut std::io::Cursor::new(b"ACL test payload"),&mut bytes,b"FileLock-test-password").unwrap();std::fs::write(&p,bytes).unwrap();
        let f=win_fs::pin(&p,false).unwrap();
        if !ntfs(&f).unwrap(){drop(f);std::fs::remove_file(p).unwrap();return;}
        let id=identity(&f).unwrap();let old=read_state(&f).unwrap();
        protect(&p,&f).unwrap();drop(f);
        assert!(std::fs::metadata(&p).unwrap().permissions().readonly());
        assert!(std::fs::OpenOptions::new().write(true).open(&p).is_err());
        assert!(OpenOptions::new().access_mode(0x100).share_mode(7).open(&p).is_err());
        // Win32 DeleteFile must reject readonly. Rust remove_file may use
        // FileDispositionInfoEx, which can bypass readonly via DELETE_CHILD.
        use std::os::windows::ffi::OsStrExt;
        let wide:Vec<u16>=p.as_os_str().encode_wide().chain(Some(0)).collect();
        assert_eq!(unsafe{windows_sys::Win32::Storage::FileSystem::DeleteFileW(wide.as_ptr())},0);
        // Ordinary direct deletion is the contract. Do not attempt
        // parent-right/readonly-override deletion or administrator bypass.
        let read=win_fs::pin(&p,false).unwrap();assert!(recorded_protection(&read).unwrap());drop(read);
        assert!(std::fs::metadata(&p).unwrap().permissions().readonly());
        let f=win_fs::pin_exclusive_read(&p).unwrap();unprotect(&p,&f).unwrap();assert!(same(&old,&read_state(&f).unwrap()).unwrap());assert!(!recorded_protection(&f).unwrap());drop(f);
        std::fs::remove_file(&p).unwrap();password_store::forget_acl(&id).unwrap();
    }
    #[test]fn protected_acl_normalizes_inherited_marker_only(){
        let old=State{acl:vec![2,0,28,0,1,0,0,0,0,0x10,20,0,1,0,0,0,1,1,0,0,0,0,0,1,0,0,0,0],protected:false,readonly:false};
        let new=with_deny(&old).unwrap();let mut normalized=new.clone();
        normalized.acl[8+DENY.len()+1]|=0x10;
        assert!(same(&new,&normalized).unwrap());
        normalized.acl[8+DENY.len()+4]^=1;
        assert!(!same(&new,&normalized).unwrap());
        let mut other=old.clone();other.acl[9]&=!0x10;
        assert!(!same(&old,&other).unwrap());
    }
    #[test]fn reversible_record(){
        let old=State{acl:vec![2,0,8,0,0,0,0,0],protected:false,readonly:false};
        let new=with_deny(&old).unwrap();assert_eq!(aces(&new.acl).unwrap(),vec![DENY.as_slice()]);
        let id="0123456789012345678901234567890123456789";
        assert_eq!(decode(id,&record(id,&old,&new)).unwrap(),(old,new));
        assert!(decode("wrong",&record(id,&State{acl:vec![2,0,8,0,0,0,0,0],protected:false,readonly:false},&State{acl:vec![],protected:true,readonly:true})).is_err());
    }
}
