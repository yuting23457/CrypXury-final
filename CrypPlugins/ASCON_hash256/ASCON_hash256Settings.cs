using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;

namespace CrypTool.Plugins.ASCON_hash256
{
    // HOWTO: rename class (click name, press F2)
    public class ASCON_hash256Settings : ISettings
    {
        #region Private Variables
        private int dummyParameter = 0;
        #endregion

        #region TaskPane Settings

        [TaskPane("Dummy Parameter", "Reserved for future settings (e.g., XOF length)", null, 1, false, ControlType.NumericUpDown, ValidationType.RangeInteger, 0, Int32.MaxValue)]
        public int DummyParameter
        {
            get => dummyParameter;
            set
            {
                if (dummyParameter != value)
                {
                    dummyParameter = value;
                    OnPropertyChanged(nameof(DummyParameter));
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

        public void Initialize() { }
    }
}
