using CrypTool.PluginBase;
using System.ComponentModel;

public class CMACSettings : ISettings
{
    private int cmacType = 0; // Default to AES-CMAC

    [TaskPane("CMAC Algorithm", "Select the desired CMAC algorithm to use", null, 1, false, ControlType.ComboBox, new string[] { "AES-CMAC", "DES-CMAC", "TripleDES-CMAC" })]
    public int CMACType
    {
        get => cmacType;
        set
        {
            if (cmacType != value)
            {
                cmacType = value;
                OnPropertyChanged(nameof(CMACType));
            }
        }
    }

    public event PropertyChangedEventHandler PropertyChanged;

    public void Initialize()
    {
    }

    protected void OnPropertyChanged(string name)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}
