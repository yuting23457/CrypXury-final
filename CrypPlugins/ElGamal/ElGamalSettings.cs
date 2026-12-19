using CrypTool.PluginBase;
using System.ComponentModel;

namespace CrypTool.Plugins.ElGamal
{
    public class ElGamalSettings : ISettings
    {
        public enum Mode
        {
            Encrypt,
            Decrypt
        }

        private Mode _operationMode = Mode.Encrypt;

        [TaskPane("Operation Mode", "Select whether to encrypt or decrypt", null, 1, false, ControlType.ComboBox, new string[] { "Encrypt", "Decrypt" })]
        public Mode OperationMode
        {
            get => _operationMode;
            set
            {
                if (_operationMode != value)
                {
                    _operationMode = value;
                    OnPropertyChanged(nameof(OperationMode));
                }
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        protected void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        public void Initialize()
        {
        }
    }
}
