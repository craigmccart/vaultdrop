param(
    [string]$RepositoryRoot = (Split-Path -Parent $PSScriptRoot)
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$assetDirectory = Join-Path $RepositoryRoot 'assets'
$pngPath = Join-Path $assetDirectory 'vaultdrop-mark.png'
$icoPath = Join-Path $assetDirectory 'vaultdrop.ico'

[System.IO.Directory]::CreateDirectory($assetDirectory) | Out-Null

function New-RoundedRectanglePath {
    param(
        [System.Drawing.RectangleF]$Bounds,
        [float]$Radius
    )

    $diameter = $Radius * 2
    $path = [System.Drawing.Drawing2D.GraphicsPath]::new()
    $path.AddArc($Bounds.Left, $Bounds.Top, $diameter, $diameter, 180, 90)
    $path.AddArc($Bounds.Right - $diameter, $Bounds.Top, $diameter, $diameter, 270, 90)
    $path.AddArc($Bounds.Right - $diameter, $Bounds.Bottom - $diameter, $diameter, $diameter, 0, 90)
    $path.AddArc($Bounds.Left, $Bounds.Bottom - $diameter, $diameter, $diameter, 90, 90)
    $path.CloseFigure()
    return $path
}

$bitmap = [System.Drawing.Bitmap]::new(512, 512, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$graphics = [System.Drawing.Graphics]::FromImage($bitmap)
$graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$graphics.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
$graphics.Clear([System.Drawing.Color]::Transparent)

$background = [System.Drawing.SolidBrush]::new([System.Drawing.ColorTranslator]::FromHtml('#101214'))
$surface = [System.Drawing.SolidBrush]::new([System.Drawing.ColorTranslator]::FromHtml('#171A1D'))
$copper = [System.Drawing.SolidBrush]::new([System.Drawing.ColorTranslator]::FromHtml('#D37945'))
$foreground = [System.Drawing.SolidBrush]::new([System.Drawing.ColorTranslator]::FromHtml('#E2E5E8'))
$borderPen = [System.Drawing.Pen]::new([System.Drawing.ColorTranslator]::FromHtml('#34393E'), 8)
$ringPen = [System.Drawing.Pen]::new([System.Drawing.ColorTranslator]::FromHtml('#D37945'), 28)

$backgroundPath = New-RoundedRectanglePath ([System.Drawing.RectangleF]::new(0, 0, 512, 512)) 72
$graphics.FillPath($background, $backgroundPath)
$graphics.FillEllipse($surface, 91, 105, 302, 302)
$graphics.DrawEllipse($ringPen, 91, 105, 302, 302)
$graphics.DrawEllipse($borderPen, 124, 138, 236, 236)

foreach ($bolt in @(
    [System.Drawing.RectangleF]::new(374, 144, 96, 28),
    [System.Drawing.RectangleF]::new(386, 242, 84, 28),
    [System.Drawing.RectangleF]::new(374, 340, 96, 28)
)) {
    $boltPath = New-RoundedRectanglePath $bolt 8
    $graphics.FillPath($copper, $boltPath)
    $boltPath.Dispose()
}

$arrow = [System.Drawing.PointF[]]@(
    [System.Drawing.PointF]::new(212, 148),
    [System.Drawing.PointF]::new(272, 148),
    [System.Drawing.PointF]::new(272, 252),
    [System.Drawing.PointF]::new(322, 252),
    [System.Drawing.PointF]::new(242, 332),
    [System.Drawing.PointF]::new(162, 252),
    [System.Drawing.PointF]::new(212, 252)
)
$graphics.FillPolygon($foreground, $arrow)
$graphics.FillEllipse($copper, 222, 343, 40, 40)
$keyStem = New-RoundedRectanglePath ([System.Drawing.RectangleF]::new(232, 363, 20, 50)) 8
$graphics.FillPath($copper, $keyStem)

$bitmap.Save($pngPath, [System.Drawing.Imaging.ImageFormat]::Png)

# Multi-resolution ICO. Small sizes are classic BMP frames (32bpp BGRA with an
# empty AND mask) because that is what every consumer of small icons expects;
# the 256px frame stays PNG-compressed, valid since Vista. A single 256 PNG
# frame renders muddy at 16px, which is how the taskbar icon looked generic.
$bmpSizes = @(16, 24, 32, 48, 64, 128)
$frames = [System.Collections.Generic.List[byte[]]]::new()
$frameSizes = [System.Collections.Generic.List[int]]::new()

foreach ($size in $bmpSizes) {
    $frameBitmap = [System.Drawing.Bitmap]::new($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $frameGraphics = [System.Drawing.Graphics]::FromImage($frameBitmap)
    $frameGraphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $frameGraphics.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $frameGraphics.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $frameGraphics.DrawImage($bitmap, [System.Drawing.Rectangle]::new(0, 0, $size, $size))
    $frameGraphics.Dispose()

    $rect = [System.Drawing.Rectangle]::new(0, 0, $size, $size)
    $data = $frameBitmap.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly,
        [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $pixels = New-Object byte[] ($data.Stride * $size)
    [System.Runtime.InteropServices.Marshal]::Copy($data.Scan0, $pixels, 0, $pixels.Length)
    $frameBitmap.UnlockBits($data)
    $frameBitmap.Dispose()

    $andStride = [int][Math]::Ceiling($size / 32.0) * 4
    $frame = [System.IO.MemoryStream]::new()
    $bw = [System.IO.BinaryWriter]::new($frame)
    $bw.Write([uint32]40)              # BITMAPINFOHEADER
    $bw.Write([int]$size)              # width
    $bw.Write([int]($size * 2))        # height: XOR + AND blocks
    $bw.Write([uint16]1)               # planes
    $bw.Write([uint16]32)              # bpp
    $bw.Write([uint32]0)               # BI_RGB
    $bw.Write([uint32]0); $bw.Write([int]0); $bw.Write([int]0); $bw.Write([uint32]0); $bw.Write([uint32]0)
    for ($y = $size - 1; $y -ge 0; $y--) {   # bottom-up BGRA rows
        $bw.Write($pixels, $y * $data.Stride, $size * 4)
    }
    $bw.Write((New-Object byte[] ($andStride * $size)))  # empty AND mask
    $bw.Flush()
    $frames.Add($frame.ToArray())
    $frameSizes.Add($size)
    $bw.Dispose(); $frame.Dispose()
}

$iconBitmap = [System.Drawing.Bitmap]::new(256, 256, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$iconGraphics = [System.Drawing.Graphics]::FromImage($iconBitmap)
$iconGraphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
$iconGraphics.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
$iconGraphics.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
$iconGraphics.DrawImage($bitmap, [System.Drawing.Rectangle]::new(0, 0, 256, 256))

$pngStream = [System.IO.MemoryStream]::new()
$iconBitmap.Save($pngStream, [System.Drawing.Imaging.ImageFormat]::Png)
$frames.Add($pngStream.ToArray())
$frameSizes.Add(256)

$iconStream = [System.IO.File]::Create($icoPath)
$writer = [System.IO.BinaryWriter]::new($iconStream)
try {
    $writer.Write([uint16]0)                  # reserved
    $writer.Write([uint16]1)                  # icon resource
    $writer.Write([uint16]$frames.Count)      # image count
    $offset = 6 + 16 * $frames.Count
    for ($i = 0; $i -lt $frames.Count; $i++) {
        $dim = if ($frameSizes[$i] -eq 256) { 0 } else { $frameSizes[$i] }
        $writer.Write([byte]$dim)             # width (0 = 256)
        $writer.Write([byte]$dim)             # height
        $writer.Write([byte]0)                # palette colours
        $writer.Write([byte]0)                # reserved
        $writer.Write([uint16]1)              # colour planes
        $writer.Write([uint16]32)             # bits per pixel
        $writer.Write([uint32]$frames[$i].Length)
        $writer.Write([uint32]$offset)
        $offset += $frames[$i].Length
    }
    foreach ($frame in $frames) { $writer.Write($frame) }
} finally {
    $writer.Dispose()
    $iconStream.Dispose()
}

$pngStream.Dispose()
$iconGraphics.Dispose()
$iconBitmap.Dispose()

$keyStem.Dispose()
$backgroundPath.Dispose()
$ringPen.Dispose()
$borderPen.Dispose()
$foreground.Dispose()
$copper.Dispose()
$surface.Dispose()
$background.Dispose()
$graphics.Dispose()
$bitmap.Dispose()

Write-Host "Wrote $pngPath"
Write-Host "Wrote $icoPath"
