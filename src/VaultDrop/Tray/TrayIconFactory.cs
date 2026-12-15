using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;

namespace VaultDrop.Tray;

public static class TrayIconFactory
{
    /// <summary>Draws the VaultDrop door-and-bolts mark: copper when locked, amber when unlocked.</summary>
    public static Icon Create(bool locked)
    {
        using var bmp = new Bitmap(32, 32);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Color.FromArgb(0x10, 0x12, 0x14));

        var metal = locked ? Color.FromArgb(0xD3, 0x79, 0x45) : Color.FromArgb(0xEE, 0xBD, 0x2B);
        using var metalBrush = new SolidBrush(metal);
        using var ringPen = new Pen(metal, 2.5f);
        using var innerPen = new Pen(Color.FromArgb(0x34, 0x39, 0x3E), 1.2f);
        using var foreground = new SolidBrush(Color.FromArgb(0xE2, 0xE5, 0xE8));

        g.DrawEllipse(ringPen, 3.5f, 5.5f, 21, 21);
        g.DrawEllipse(innerPen, 6.5f, 8.5f, 15, 15);
        g.FillRectangle(metalBrush, 22, 9, 8, 2.5f);
        g.FillRectangle(metalBrush, 23, 15, 7, 2.5f);
        g.FillRectangle(metalBrush, 22, 21, 8, 2.5f);

        PointF[] arrow =
        [
            new(11.5f, 9), new(16.5f, 9), new(16.5f, 16),
            new(20, 16), new(14, 22), new(8, 16), new(11.5f, 16)
        ];
        g.FillPolygon(foreground, arrow);
        g.FillEllipse(metalBrush, 12.3f, 23, 3.4f, 3.4f);

        var handle = bmp.GetHicon();
        try
        {
            using var borrowed = Icon.FromHandle(handle);
            return (Icon)borrowed.Clone();
        }
        finally
        {
            DestroyIcon(handle);
        }
    }

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(nint handle);
}
