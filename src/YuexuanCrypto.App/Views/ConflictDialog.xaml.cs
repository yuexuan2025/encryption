using System.Windows;
using YuexuanCrypto.Core.Pipeline;

namespace YuexuanCrypto.App.Views;

public partial class ConflictDialog : Window
{
    public ConflictPolicy SelectedPolicy { get; private set; } = ConflictPolicy.Skip;
    public bool ApplyToAll { get; private set; }

    public ConflictDialog(string relativePath)
    {
        InitializeComponent();
        FileNameText.Text = relativePath;
        // 只显示一行省略号，完整路径放在提示里，避免超长路径把按钮挤出可视区
        FileNameText.ToolTip = relativePath;
    }

    private void OnOverwrite(object sender, RoutedEventArgs e)
    {
        SelectedPolicy = ConflictPolicy.Overwrite;
        ApplyToAll = ApplyAllBox.IsChecked == true;
        DialogResult = true;
    }

    private void OnSkip(object sender, RoutedEventArgs e)
    {
        SelectedPolicy = ConflictPolicy.Skip;
        ApplyToAll = ApplyAllBox.IsChecked == true;
        DialogResult = true;
    }

    private void OnRename(object sender, RoutedEventArgs e)
    {
        SelectedPolicy = ConflictPolicy.Rename;
        ApplyToAll = ApplyAllBox.IsChecked == true;
        DialogResult = true;
    }

    private void OnCancel(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }
}
