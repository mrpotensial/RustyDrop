//! Native Windows PDF page-to-PNG renderer using WinRT `Windows::Data::Pdf::PdfDocument`.
//! Initializes COM/WinRT on worker threads so rendering works reliably inside `spawn_blocking`.

use std::path::Path;

use windows::Data::Pdf::{PdfDocument, PdfPageRenderOptions};
use windows::Storage::StorageFile;
use windows::Storage::Streams::{DataReader, InMemoryRandomAccessStream};
use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};
use windows::core::HSTRING;

struct ComGuard(bool);

impl ComGuard {
    fn init() -> Self {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        Self(hr.is_ok())
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

/// Strips Windows' `\\?\` verbatim prefix returned by `std::fs::canonicalize()`, because WinRT
/// `StorageFile::GetFileFromPathAsync` rejects `\\?\` with `0x800700A1`.
fn winrt_friendly_path(path: &Path) -> HSTRING {
    let raw = path.to_string_lossy();
    let cleaned = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(local) = raw.strip_prefix(r"\\?\") {
        local.to_string()
    } else {
        raw.into_owned()
    };
    HSTRING::from(cleaned)
}

/// Returns the total number of pages in a PDF file.
pub fn page_count(path: &Path) -> Result<u32, String> {
    let _com = ComGuard::init();
    let hpath = winrt_friendly_path(path);
    let file = StorageFile::GetFileFromPathAsync(&hpath)
        .map_err(|e| format!("open pdf: {e}"))?
        .join()
        .map_err(|e| format!("open pdf join: {e}"))?;
    let doc = PdfDocument::LoadFromFileAsync(&file)
        .map_err(|e| format!("load pdf: {e}"))?
        .join()
        .map_err(|e| format!("load pdf join: {e}"))?;
    doc.PageCount().map_err(|e| format!("page count: {e}"))
}

/// Renders a single 1-indexed PDF page to PNG bytes for mobile-safe browser preview.
pub fn render_page_png(path: &Path, page_1based: u32, max_width: u32) -> Result<(Vec<u8>, u32), String> {
    let _com = ComGuard::init();
    let hpath = winrt_friendly_path(path);
    let file = StorageFile::GetFileFromPathAsync(&hpath)
        .map_err(|e| format!("open pdf: {e}"))?
        .join()
        .map_err(|e| format!("open pdf join: {e}"))?;
    let doc = PdfDocument::LoadFromFileAsync(&file)
        .map_err(|e| format!("load pdf: {e}"))?
        .join()
        .map_err(|e| format!("load pdf join: {e}"))?;
    let total = doc.PageCount().map_err(|e| format!("page count: {e}"))?;
    if total == 0 {
        return Err("PDF has no pages".into());
    }
    let idx = page_1based.saturating_sub(1).min(total - 1);
    let page = doc.GetPage(idx).map_err(|e| format!("get page: {e}"))?;

    let stream = InMemoryRandomAccessStream::new().map_err(|e| format!("stream: {e}"))?;
    let opts = PdfPageRenderOptions::new().map_err(|e| format!("opts: {e}"))?;
    let target_w = max_width.clamp(480, 1800);
    let _ = opts.SetDestinationWidth(target_w);

    page.RenderWithOptionsToStreamAsync(&stream, &opts)
        .map_err(|e| format!("render: {e}"))?
        .join()
        .map_err(|e| format!("render join: {e}"))?;

    let size = stream.Size().map_err(|e| format!("size: {e}"))? as usize;
    let input = stream.GetInputStreamAt(0).map_err(|e| format!("input: {e}"))?;
    let reader = DataReader::CreateDataReader(&input).map_err(|e| format!("reader: {e}"))?;
    reader
        .LoadAsync(size as u32)
        .map_err(|e| format!("load bytes: {e}"))?
        .join()
        .map_err(|e| format!("load bytes join: {e}"))?;
    let mut buf = vec![0u8; size];
    reader.ReadBytes(&mut buf).map_err(|e| format!("read bytes: {e}"))?;
    Ok((buf, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_verbatim_prefix_for_winrt() {
        assert_eq!(
            winrt_friendly_path(Path::new(r"\\?\Q:\SHARE\test\FILE_DUMMY.pdf")).to_string(),
            r"Q:\SHARE\test\FILE_DUMMY.pdf"
        );
        assert_eq!(
            winrt_friendly_path(Path::new(r"\\?\UNC\server\share\doc.pdf")).to_string(),
            r"\\server\share\doc.pdf"
        );
    }
}
