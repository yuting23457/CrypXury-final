using System;
using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Math;

namespace DSAParameterGenerator
{
    public class DSAParameterGeneratorSettings : ISettings
    {
        #region Private Variables

        private int primeQBits = 160;
        private int primePBits = 1024;

        #endregion

        #region TaskPane Settings

        [TaskPane("P bits", "Prime P Bits Tooltip", null, 1, false, ControlType.NumericUpDown, ValidationType.RangeInteger, 512, 4096)]
        public int PrimePBits
        {
            get => primePBits;
            set
            {
                if (primePBits != value)
                {
                    primePBits = value;
                    OnPropertyChanged(nameof(PrimePBits));
                }
            }
        }

        [TaskPane("Q bits", "Prime Q Bits Tooltip", null, 2, false, ControlType.NumericUpDown, ValidationType.RangeInteger, 160, 256)]
        public int PrimeQBits
        {
            get => primeQBits;
            set
            {
                if (primeQBits != value)
                {
                    primeQBits = value;
                    OnPropertyChanged(nameof(PrimeQBits));
                }
            }
        }

        #endregion

        #region Events

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        #endregion

        #region ISettings Implementation

        public void Initialize() {}

        #endregion
    }
}
