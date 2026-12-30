using System;
using System.Runtime.InteropServices;
using System.Windows;

namespace WpfSmoke;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        var application = new Application();
        var window = (Window)Application.LoadComponent(new Uri("MainWindow.xaml", UriKind.Relative));
        window.DataContext = $"{RuntimeInformation.FrameworkDescription} · {RuntimeInformation.ProcessArchitecture} · Windows {Environment.OSVersion.Version}";

        if (Array.Exists(args, argument => argument == "--smoke-test"))
        {
            window.ContentRendered += (_, _) => window.Close();
        }

        return application.Run(window);
    }
}
