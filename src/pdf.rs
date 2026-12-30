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

/// Returns the total number of pages in a PDF file.
pub fn page_count(path: &Path) -> Result<u32, String> {
    let _com = ComGuard::init();
    let hpath = HSTRING::from(path.as_os_str());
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
    let hpath = HSTRING::from(path.as_os_str());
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
