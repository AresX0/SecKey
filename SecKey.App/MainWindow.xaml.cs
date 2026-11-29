using System.ComponentModel;
using System.Windows;

namespace SecKey.App;

public partial class MainWindow : Window
{
    public MainWindow() => InitializeComponent();

    protected override void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (e.Cancel || App.Current.IsShutdownComplete)
            return;
        e.Cancel = true;
        _ = App.Current.RequestShutdownAsync();
    }
}