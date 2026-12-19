using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;

namespace CrypTool.Plugins.ascon_converter
{
    // HOWTO: rename class (click name, press F2)
    public class ascon_converterSettings : ISettings
    {
        #region Private Variables

        private ConversionMode mode = ConversionMode.HexToBytes;

        #endregion

        #region TaskPane Settings

        [TaskPane("Conversion Mode",
                  "Select how to convert the input data.",
                  null, 1, false,
                  ControlType.ComboBox,
                  new string[]
                  {
                      "Auto Detect",
                      "Hex → Byte Array",
                      "Byte Array → Hex",
                      "Text → Byte Array",
                      "Byte Array → Text"
                  })]
        public ConversionMode Mode
        {
            get => mode;
            set
            {
                if (mode != value)
                {
                    mode = value;
                    OnPropertyChanged(nameof(Mode));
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

        public void Dispose() { }

        #region Enum

        public enum ConversionMode
        {
            AutoDetect = 0,
            HexToBytes = 1,
            BytesToHex = 2,
            TextToBytes = 3,
            BytesToText = 4
        }

        #endregion
    }
}
