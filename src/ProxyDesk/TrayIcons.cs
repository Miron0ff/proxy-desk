using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;

namespace ProxyDesk;

internal sealed class TrayIcons : IDisposable
{
    public Icon Idle { get; } = MakeIcon(Color.FromArgb(109, 123, 143));
    public Icon Running { get; } = MakeIcon(Color.FromArgb(19, 122, 72));
    public Icon Error { get; } = MakeIcon(Color.FromArgb(184, 54, 57));

    private static Icon MakeIcon(Color color)
    {
        using var bitmap = new Bitmap(32, 32);
        using var graphics = Graphics.FromImage(bitmap);
        using var brush = new SolidBrush(color);
        using var pen = new Pen(Color.White, 2.5f);
        graphics.SmoothingMode = SmoothingMode.AntiAlias;
        graphics.FillEllipse(brush, 2, 2, 28, 28);
        graphics.DrawLine(pen, 9, 13, 23, 13);
        graphics.DrawLine(pen, 9, 19, 23, 19);

        var handle = bitmap.GetHicon();
        try
        {
            using var icon = Icon.FromHandle(handle);
            return (Icon)icon.Clone();
        }
        finally
        {
            DestroyIcon(handle);
        }
    }

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(nint handle);

    public void Dispose()
    {
        Idle.Dispose();
        Running.Dispose();
        Error.Dispose();
    }
}
