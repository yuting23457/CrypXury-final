using CrypTool.PluginBase;
using System.ComponentModel;

public class MEMSettings : ISettings, INotifyPropertyChanged
{
    private string baseValue = "2";
    private string exponent = "10";
    private string modulus = "1000";

    [Category("Settings")]
    [DisplayName("Base Value")]
    [Description("The base value for the modular exponentiation.")]
    public string BaseValue
    {
        get { return baseValue; }
        set
        {
            if (baseValue != value)
            {
                baseValue = value;
                OnPropertyChanged("BaseValue");
            }
        }
    }

    [Category("Settings")]
    [DisplayName("Exponent")]
    [Description("The exponent value for the modular exponentiation.")]
    public string Exponent
    {
        get { return exponent; }
        set
        {
            if (exponent != value)
            {
                exponent = value;
                OnPropertyChanged("Exponent");
            }
        }
    }

    [Category("Settings")]
    [DisplayName("Modulus")]
    [Description("The modulus value for the modular exponentiation.")]
    public string Modulus
    {
        get { return modulus; }
        set
        {
            if (modulus != value)
            {
                modulus = value;
                OnPropertyChanged("Modulus");
            }
        }
    }

    public event PropertyChangedEventHandler PropertyChanged;

    public void Initialize() {}

    public void Update() {}

    protected virtual void OnPropertyChanged(string propertyName)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}
