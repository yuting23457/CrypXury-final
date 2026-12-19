using CrypTool.PluginBase;
using System.ComponentModel;

namespace CrypTool.Plugins.ElGamalConverter
{
    public class ConverterSettings : ISettings
    {
        public event PropertyChangedEventHandler PropertyChanged;

        protected void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        public void Initialize() {}
    }
}
