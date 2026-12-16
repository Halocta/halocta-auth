export async function readBrandLogo(file: File, t: (zh: string, en: string) => string): Promise<string> {
  const formatError = t("请选择 64 KiB 以内的 PNG 或 JPEG 图片。", "Choose a PNG or JPEG image up to 64 KiB.");
  if (!file.size || file.size > 65536) throw new Error(formatError);
  const header = new Uint8Array(await file.slice(0, 8).arrayBuffer());
  const png = [137, 80, 78, 71, 13, 10, 26, 10].every((byte, index) => header[index] === byte);
  const jpeg = header[0] === 255 && header[1] === 216 && header[2] === 255;
  if (!png && !jpeg) throw new Error(formatError);
  const result = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(new Error(formatError));
    reader.readAsDataURL(new Blob([file], { type: png ? "image/png" : "image/jpeg" }));
  });
  const img = new Image();
  img.src = result;
  try { await img.decode(); }
  catch { throw new Error(formatError); }
  if (img.naturalWidth > 1024 || img.naturalHeight > 1024)
    throw new Error(t("图片宽高均须在 1024 像素以内。", "Each image dimension must be 1024 px or less."));
  return result;
}
