using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;

namespace CrypTool.Plugins.ElGamalSignature
{
    public class ElGamalSignatureSettings : ISettings
    {
        private ElGamalSignature.Mode _operationMode;

        [TaskPane("Operation Mode", "Select whether to sign or verify", null, 1, false, ControlType.ComboBox, new string[] { "Sign", "Verify" })]
        public ElGamalSignature.Mode OperationMode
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

        public void Initialize() { }
    }
}
