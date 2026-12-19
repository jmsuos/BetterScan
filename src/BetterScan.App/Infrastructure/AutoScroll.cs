using System.Windows;
using System.Windows.Controls;

namespace BetterScan.App;

/// <summary>Laat een TextBox automatisch naar beneden scrollen bij nieuwe tekst (updatelog).</summary>
public static class AutoScroll
{
    public static readonly DependencyProperty EnabledProperty = DependencyProperty.RegisterAttached(
        "Enabled", typeof(bool), typeof(AutoScroll), new PropertyMetadata(false, OnChanged));

    public static bool GetEnabled(DependencyObject o) => (bool)o.GetValue(EnabledProperty);
    public static void SetEnabled(DependencyObject o, bool v) => o.SetValue(EnabledProperty, v);

    private static void OnChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is TextBox tb && e.NewValue is true)
            tb.TextChanged += (_, _) => tb.ScrollToEnd();
    }
}
