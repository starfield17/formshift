// SPDX-License-Identifier: BSD-3-Clause

use alloc::{format, string::String, vec::Vec};
use formshift_common::{ApplyOutcome, VarsArchive};
use uefi::fs::{self, FileSystem};
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::media::{
    file::{Directory, File, FileAttribute, FileHandle, FileInfo, FileMode},
    fs::SimpleFileSystem,
};
use uefi::{CStr16, CString16, Status, boot, cstr16};

use crate::open_protocol;

pub const BASE: &CStr16 = cstr16!(r"\EFI\formshift");
pub const PATCH: &CStr16 = cstr16!(r"\EFI\formshift\patch.bin");
pub const LOG: &CStr16 = cstr16!(r"\EFI\formshift\apply.log");
pub const RESULT: &CStr16 = cstr16!(r"\EFI\formshift\apply_result.json");

pub fn open() -> Result<(FileSystem, Directory), Status> {
    let image = open_protocol::<LoadedImage>(boot::image_handle())?;
    let device = image.device().ok_or(Status::NOT_FOUND)?;
    let mut volume = open_protocol::<SimpleFileSystem>(device)?;
    let root = volume.open_volume().map_err(|error| error.status())?;
    Ok((FileSystem::new(volume), root))
}

pub fn fs_status(error: fs::Error) -> Status {
    match error {
        fs::Error::Io(error) => error.uefi_error.status(),
        _ => Status::INVALID_PARAMETER,
    }
}

pub fn read(root: &mut Directory, path: &CStr16) -> Result<Vec<u8>, Status> {
    let mut file = root
        .open(path, FileMode::Read, FileAttribute::empty())
        .map_err(|error| error.status())?
        .into_regular_file()
        .ok_or(Status::INVALID_PARAMETER)?;
    let info = file
        .get_boxed_info::<FileInfo>()
        .map_err(|error| error.status())?;
    let size = usize::try_from(info.file_size()).map_err(|_| Status::BAD_BUFFER_SIZE)?;
    let mut data = Vec::new();
    data.try_reserve_exact(size)
        .map_err(|_| Status::OUT_OF_RESOURCES)?;
    data.resize(size, 0);
    let read = file.read(&mut data).map_err(|error| error.status())?;
    if read != size {
        return Err(Status::DEVICE_ERROR);
    }
    Ok(data)
}

// F2 ← S1, D4. Never reuse an ID's backup. FileSystem::write flushes the
// new file before it closes, then a fresh handle reads it back from the ESP.
pub fn backup(
    fs: &mut FileSystem,
    root: &mut Directory,
    id: &str,
    originals: &VarsArchive,
) -> Result<String, Status> {
    let directory = format!(r"\EFI\formshift\backups\{id}");
    let path = CString16::try_from(format!("{directory}\\backup.bin").as_str())
        .map_err(|_| Status::INVALID_PARAMETER)?;
    let directory =
        CString16::try_from(directory.as_str()).map_err(|_| Status::INVALID_PARAMETER)?;
    fs.create_dir_all(directory.as_ref()).map_err(fs_status)?;
    if fs.try_exists(path.as_ref()).map_err(fs_status)? {
        return Err(Status::ALREADY_STARTED);
    }
    let bytes = originals.encode().map_err(|_| Status::BAD_BUFFER_SIZE)?;
    fs.write(path.as_ref(), &bytes).map_err(fs_status)?;
    if VarsArchive::decode(&read(root, &path)?).as_ref() != Ok(originals) {
        return Err(Status::COMPROMISED_DATA);
    }
    Ok(format!("backups/{id}/backup.bin"))
}

// F2 ← S1, D4. Rename via SetInfo so a patch with unreadable contents can
// still be quarantined, and the pending name never requires a second copy.
pub fn consume(
    fs: &mut FileSystem,
    root: &mut Directory,
    outcome: ApplyOutcome,
) -> Result<(), Status> {
    let (name, path) = match outcome {
        ApplyOutcome::Applied => (
            cstr16!("patch.applied.bin"),
            cstr16!(r"\EFI\formshift\patch.applied.bin"),
        ),
        ApplyOutcome::Aborted(_) | ApplyOutcome::PartialError => (
            cstr16!("patch.aborted.bin"),
            cstr16!(r"\EFI\formshift\patch.aborted.bin"),
        ),
    };
    let mut file = match open_writable(root, PATCH) {
        Ok(file) => file,
        Err(Status::NOT_FOUND) => return Ok(()),
        Err(status) => return Err(status),
    };
    let info = file
        .get_boxed_info::<FileInfo>()
        .map_err(|error| error.status())?;
    match open_writable(root, path) {
        Ok(stale) => stale
            .into_regular_file()
            .ok_or(Status::INVALID_PARAMETER)?
            .delete()
            .map_err(|error| error.status())?,
        Err(Status::NOT_FOUND) => {}
        Err(status) => return Err(status),
    }
    set_info(&mut file, &info, name, info.attribute())?;
    file.flush().map_err(|error| error.status())?;
    drop(file);
    if fs.try_exists(PATCH).map_err(fs_status)? || !fs.try_exists(path).map_err(fs_status)? {
        return Err(Status::COMPROMISED_DATA);
    }
    Ok(())
}

fn open_writable(root: &mut Directory, path: &CStr16) -> Result<FileHandle, Status> {
    let attrs = FileAttribute::empty();
    match root.open(path, FileMode::ReadWrite, attrs) {
        Ok(file) => return Ok(file),
        Err(error)
            if matches!(
                error.status(),
                Status::ACCESS_DENIED | Status::WRITE_PROTECTED
            ) =>
        {
            let mut file = root
                .open(path, FileMode::Read, attrs)
                .map_err(|error| error.status())?;
            let info = file
                .get_boxed_info::<FileInfo>()
                .map_err(|error| error.status())?;
            if !info.attribute().contains(FileAttribute::READ_ONLY) {
                return Err(error.status());
            }
            // UEFI 2.10 §13.5.16 permits clearing READ_ONLY by itself.
            set_info(
                &mut file,
                &info,
                info.file_name(),
                info.attribute() - FileAttribute::READ_ONLY,
            )?;
        }
        Err(error) => return Err(error.status()),
    }
    root.open(path, FileMode::ReadWrite, attrs)
        .map_err(|error| error.status())
}

fn set_info(
    file: &mut FileHandle,
    info: &FileInfo,
    name: &CStr16,
    attrs: FileAttribute,
) -> Result<(), Status> {
    #[repr(align(8))]
    struct InfoBuffer([u8; 128]);
    let mut buffer = InfoBuffer([0; 128]);
    let updated = FileInfo::new(
        &mut buffer.0,
        info.file_size(),
        info.physical_size(),
        *info.create_time(),
        *info.last_access_time(),
        *info.modification_time(),
        attrs,
        name,
    )
    .map_err(|_| Status::BAD_BUFFER_SIZE)?;
    file.set_info(updated).map_err(|error| error.status())
}
