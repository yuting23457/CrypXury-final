using CrypTool.PluginBase;
using System.ComponentModel;

namespace CrypTool.Plugins.PKIStandardOCSPClient
{
    public class PKIStandardOCSPClientSettings : ISettings
    {
        private int timeoutSeconds = 10;
        private int maximumResponseSizeMegabytes = 1;

        [TaskPane(
            "Timeout Seconds",
            "Maximum time to wait for the OCSP responder. Allowed range: 1 to 60 seconds.",
            null,
            1,
            false,
            ControlType.NumericUpDown,
            ValidationType.RangeInteger,
            1,
            60)]
        public int TimeoutSeconds
        {
            get { return timeoutSeconds; }
            set
            {
                if (timeoutSeconds != value)
                {
                    timeoutSeconds = value;
                    OnPropertyChanged("TimeoutSeconds");
                }
            }
        }

        [TaskPane(
            "Maximum Response Size MB",
            "Maximum OCSP response size to read into memory. Allowed range: 1 to 10 MB.",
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
