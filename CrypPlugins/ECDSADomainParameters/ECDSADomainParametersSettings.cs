using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Windows;

namespace CrypTool.Plugins.ECDSADomainParameters
{
    public class ECDSADomainParametersSettings : ISettings
    {
        #region Private Variables

        private int curveName;

        #endregion

        #region TaskPane Settings

        [TaskPane("Curve Name", "Select the curve name", null, 1, false, ControlType.ComboBox, new string[] { "secp256r1", "secp384r1", "secp521r1" })]
        public int CurveName
        {
            get => curveName;
            set
            {
                if (curveName != value)
                {
                    curveName = value;
                    OnPropertyChanged(nameof(CurveName));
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

        public void Initialize()
        {

        }

        #endregion
    }
}