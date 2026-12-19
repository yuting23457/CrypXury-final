using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;

namespace CrypTool.Plugins.ascon_xof_converter
{
    // HOWTO: rename class (click name, press F2)
    public class ascon_xof_converterSettings : ISettings
    {
            private ConversionMode mode = ConversionMode.AutoDetect;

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

            public event PropertyChangedEventHandler PropertyChanged;
            private void OnPropertyChanged(string propertyName)
            {
                EventsHelper.PropertyChanged(PropertyChanged, this, propertyName);
            }

            public void Initialize() { }
            public void Dispose() { }

            public enum ConversionMode
            {
                AutoDetect = 0,
                HexToBytes = 1,
                BytesToHex = 2,
                TextToBytes = 3,
                BytesToText = 4
            }
        }
    }
