using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;

namespace CrypTool.Plugins.ASCON_AEAD
{
    // HOWTO: rename class (click name, press F2)
    public class ASCON_AEADSettings : ISettings
    {
        #region Private Variables

        private Operation _operationMode = Operation.Encrypt;
        #endregion

        #region Enums

        public enum Operation
        {
            Encrypt,
            Decrypt
        }

        #endregion
        #region TaskPane Settings

        [TaskPane("Operation Mode", "Select encryption or decryption mode", "General", 1, false, ControlType.ComboBox, new[] { "Encrypt", "Decrypt" })]
        public Operation OperationMode
        {
            get => _operationMode;
            set
            {
                if (_operationMode != value)
                {
                    _operationMode = value;
                    OnPropertyChanged("OperationMode");
                }
            }
        }
        #endregion

        #region Events

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string propertyName)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(propertyName));
        }

        #endregion

        public void Initialize()
        {

        }
    }
}
