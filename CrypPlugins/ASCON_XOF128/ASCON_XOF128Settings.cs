using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;

namespace CrypTool.Plugins.ASCON_XOF128
{
    public class ASCON_XOF128Settings : ISettings
    {
        private bool uppercaseHex = true;
        private int outputLength = 32; // default output length (bytes)

        private bool hexInput = false;

        [TaskPane(
            "Hex Input",
            "If checked, input will be interpreted as hexadecimal bytes.",
            null, 3, false,
            ControlType.CheckBox)]
        public bool HexInput
        {
            get => hexInput;
            set
            {
                if (hexInput != value)
                {
                    hexInput = value;
                    OnPropertyChanged(nameof(HexInput));
                }
            }
        }


        [TaskPane(
            "Uppercase Hex",
            "If checked, the hex digest will use uppercase A–F.",
            null, 1, false,
            ControlType.CheckBox)]
        public bool UppercaseHex
        {
            get => uppercaseHex;
            set
            {
                if (uppercaseHex != value)
                {
                    uppercaseHex = value;
                    OnPropertyChanged(nameof(UppercaseHex));
                }
            }
        }

        [TaskPane(
            "Output Length (bytes)",
            "Set the desired output length for the XOF digest.",
            null, 2, false,
            ControlType.NumericUpDown)]


        public int OutputLength
        {
            get => outputLength;
            set
            {
                if (value < 1) value = 1; // minimum 1 byte
                if (outputLength != value)
                {
                    outputLength = value;
                    OnPropertyChanged(nameof(OutputLength));
                }
            }
        }

        #region ISettings plumbing

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string propertyName)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(propertyName));
        }

        public void Initialize() { }
        public void Dispose() { }

        #endregion
    }
}
