//! Native Windows PDF page-to-PNG renderer using WinRT `Windows::Data::Pdf::PdfDocument`.
//! Zero external DLLs or C dependencies; works on both x64 and ARM64 Windows 10/11.

use std::path::Path;

use windows::Data::Pdf::{PdfDocument, PdfPageRenderOptions};
use windows::Storage::StorageFile;
use windows::Storage::Streams::{DataReader, InMemoryRandomAccessStream};
use windows::core::HSTRING;

/// Returns the total number of pages in a PDF file.
pub fn page_count(path: &Path) -> Result<u32, String> {
    let hpath = HSTRING::from(path.as_os_str());
    let file = StorageFile::GetFileFromPathAsync(&hpath)
        .map_err(|e| e.to_string())?
        .join()
        .map_err(|e| e.to_string())?;
    let doc = PdfDocument::LoadFromFileAsync(&file)
        .map_err(|e| e.to_string())?
        .join()
        .map_err(|e| e.to_string())?;
    doc.PageCount().map_err(|e| e.to_string())
}

/// Renders a single 1-indexed PDF page to PNG bytes for mobile-safe browser preview.
pub fn render_page_png(path: &Path, page_1based: u32, max_width: u32) -> Result<(Vec<u8>, u32), String> {
    let hpath = HSTRING::from(path.as_os_str());
    let file = StorageFile::GetFileFromPathAsync(&hpath)
        .map_err(|e| e.to_string())?
        .join()
        .map_err(|e| e.to_string())?;
    let doc = PdfDocument::LoadFromFileAsync(&file)
        .map_err(|e| e.to_string())?
        .join()
        .map_err(|e| e.to_string())?;
    let total = doc.PageCount().map_err(|e| e.to_string())?;
    if total == 0 {
        return Err("PDF has no pages".into());
    }
    let idx = page_1based.saturating_sub(1).min(total - 1);
    let page = doc.GetPage(idx).map_err(|e| e.to_string())?;

    let stream = InMemoryRandomAccessStream::new().map_err(|e| e.to_string())?;
    let opts = PdfPageRenderOptions::new().map_err(|e| e.to_string())?;
    let target_w = max_width.clamp(480, 1800);
    let _ = opts.SetDestinationWidth(target_w);

    page.RenderWithOptionsToStreamAsync(&stream, &opts)
        .map_err(|e| e.to_string())?
        .join()
        .map_err(|e| e.to_string())?;

    let size = stream.Size().map_err(|e| e.to_string())? as usize;
    let input = stream.GetInputStreamAt(0).map_err(|e| e.to_string())?;
    let reader = DataReader::CreateDataReader(&input).map_err(|e| e.to_string())?;
    reader
        .LoadAsync(size as u32)
        .map_err(|e| e.to_string())?
        .join()
        .map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; size];
    reader.ReadBytes(&mut buf).map_err(|e| e.to_string())?;
    Ok((buf, total))
}
