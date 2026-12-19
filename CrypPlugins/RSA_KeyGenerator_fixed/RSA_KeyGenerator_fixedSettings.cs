using System.ComponentModel;
using CrypTool.PluginBase;

namespace CrypTool.Plugins.RSA_KeyGeneratorFixed
{
    public class RSAKeyGeneratorFixedSettings : ISettings
    {
        private int keySize = 2048;
        private bool useFixedKey = true;

        [TaskPane("Use Fixed Key", "Use the built-in fixed 2048-bit key pair for demo", null, 1, false, ControlType.CheckBox, "", null)]
        public bool UseFixedKey
        {
            get => useFixedKey;
            set
            {
                if (useFixedKey != value)
                {
                    useFixedKey = value;
                    OnPropertyChanged(nameof(UseFixedKey));
                }
            }
        }

        [TaskPane("Key Size", "Key size in bits (used only when generating random keys)", null, 2, false, ControlType.ComboBox, new string[] { "1024", "2048", "4096" })]
        public int KeySize
        {
            get => keySize;
            set
            {
                if (keySize != value)
                {
                    keySize = value;
                    OnPropertyChanged(nameof(KeySize));
                }
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;
        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        public void Initialize() { }
        public void Dispose() { }
    }
}
