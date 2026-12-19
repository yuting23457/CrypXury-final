using CrypTool.PluginBase;
using System.ComponentModel;

namespace CrypTool.Plugins.PKIStandardOCSPVerify
{
    public class PKIStandardOCSPVerifySettings : ISettings
    {
        private int allowedClockSkewMinutes = 5;
        private int maximumResponseSizeMegabytes = 1;

        [TaskPane(
            "Allowed Clock Skew Minutes",
            "Allowed time tolerance for OCSP thisUpdate and nextUpdate checks. Allowed range: 0 to 30 minutes.",
            null,
            1,
            false,
            ControlType.NumericUpDown,
            ValidationType.RangeInteger,
            0,
            30)]
        public int AllowedClockSkewMinutes
        {
            get { return allowedClockSkewMinutes; }
            set
            {
                if (allowedClockSkewMinutes != value)
                {
                    allowedClockSkewMinutes = value;
                    OnPropertyChanged("AllowedClockSkewMinutes");
                }
            }
        }

        [TaskPane(
            "Maximum Response Size MB",
            "Maximum OCSP response size accepted by the verifier. Allowed range: 1 to 10 MB.",
            null,
            2,
            false,
            ControlType.NumericUpDown,
            ValidationType.RangeInteger,
            1,
            10)]
        public int MaximumResponseSizeMegabytes
        {
            get { return maximumResponseSizeMegabytes; }
            set
            {
                if (maximumResponseSizeMegabytes != value)
                {
                    maximumResponseSizeMegabytes = value;
                    OnPropertyChanged("MaximumResponseSizeMegabytes");
                }
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        public void Initialize()
        {
        }

        private void OnPropertyChanged(string propertyName)
        {
            if (PropertyChanged != null)
            {
                PropertyChanged(this, new PropertyChangedEventArgs(propertyName));
            }
        }
    }
}
