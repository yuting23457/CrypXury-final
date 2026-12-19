using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;

namespace CrypTool.Plugins.ECDSA
{
    // HOWTO: rename class (click name, press F2)
    public class ECDSASettings : ISettings
    {
        #region Private Variables

        private int action;
        private int hash;

        #endregion

        #region TaskPane Settings

        /// <summary>
        /// HOWTO: This is an example for a setting entity shown in the settings pane on the right of the CT2 main window.
        /// This example setting uses a number field input, but there are many more input types available, see ControlType enumeration.
        /// </summary>
        [TaskPane("Operation", "Choose whether to sign or verify.", null, 1, false, ControlType.ComboBox, new[] { "Sign", "Verify" })]
        public int Action
        {
            get => action;
            set
            {
                if (action != value)
                {
                    action = value;
                    OnPropertyChanged("Action");
                }
            }
        }
        [TaskPane("Hash Algorithm", "Choose the hash algorithm to use.", null, 2, false, ControlType.ComboBox, new[] { "SHA1", "SHA-256", "SHA-384", "SHA-512", "SHA3" })]
        public int HashAlgorithm
        {
            get => hash;
            set
            {
                if (hash != value)
                {
                    hash = value;
                    OnPropertyChanged("HashAlgorithm");
                }
            }
        }

        #endregion

        #region Events

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string propertyName)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, propertyName);
        }

        #endregion

        public void Initialize()
        {

        }
    }
}