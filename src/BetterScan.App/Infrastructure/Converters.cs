using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using BetterScan.Core;

namespace BetterScan.App;

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public bool Invert { get; set; }

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var b = value is bool v && v;
        if (value is int i) b = i > 0;
        if (value is string s) b = !string.IsNullOrWhiteSpace(s);
        if (value != null && value is not bool && value is not int && value is not string) b = true;
        return b ^ Invert ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

public sealed class CategoryBrushConverter : IValueConverter
{
    private static readonly Brush Malware = Freeze(new SolidColorBrush(Color.FromRgb(0xE5, 0x48, 0x4D)));
    private static readonly Brush Pup = Freeze(new SolidColorBrush(Color.FromRgb(0xF5, 0xA5, 0x24)));
    private static readonly Brush Pum = Freeze(new SolidColorBrush(Color.FromRgb(0xA3, 0x7B, 0xFF)));
    private static readonly Brush Susp = Freeze(new SolidColorBrush(Color.FromRgb(0x8A, 0x93, 0xA6)));

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) => value switch
    {
        ThreatCategory.Malware => Malware,
        ThreatCategory.PUP => Pup,
        ThreatCategory.PUM => Pum,
        _ => Susp,
    };

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static Brush Freeze(Brush b)
    {
        b.Freeze();
        return b;
    }
}

public sealed class StatusBrushConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is bool ok && ok
            ? new SolidColorBrush(Color.FromRgb(0x3D, 0xBE, 0x7A))
            : new SolidColorBrush(Color.FromRgb(0xF5, 0xA5, 0x24));

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
