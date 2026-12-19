using CrypTool.PluginBase;
using System.ComponentModel;

namespace CrypTool.Plugins.TLS13Record
{
    public enum TLS13RecordAction
    {
        Encrypt,
        Decrypt
    }

    public enum TLS13RecordDirection
    {
        ClientToServer,
        ServerToClient
    }

    public enum TLS13RecordInnerContentType
    {
        ApplicationData,
        Alert
    }

    public class TLS13RecordSettings : ISettings
    {
        private TLS13RecordAction action = TLS13RecordAction.Encrypt;
        private TLS13RecordDirection direction =
            TLS13RecordDirection.ClientToServer;
        private TLS13RecordInnerContentType innerContentType =
            TLS13RecordInnerContentType.ApplicationData;
        private int paddingLength;

        [TaskPane("Action",
            "Encrypt application data or decrypt a complete TLSCiphertext record.",
            null, 0, false, ControlType.ComboBox,
            new string[] { "Encrypt", "Decrypt" })]
        public TLS13RecordAction Action
        {
            get { return action; }
            set
            {
                action = value;
                OnPropertyChanged("Action");
            }
        }

        [TaskPane("Direction",
            "Select the TLS traffic direction and corresponding application write key/IV.",
            null, 1, false, ControlType.ComboBox,
            new string[] { "Client -> Server", "Server -> Client" })]
        public TLS13RecordDirection Direction
        {
            get { return direction; }
            set
            {
                direction = value;
                OnPropertyChanged("Direction");
            }
        }

        [TaskPane("Inner Content Type (Encrypt)",
            "Select application_data or alert for TLSInnerPlaintext encryption. Decrypt always recovers the authenticated type.",
            null, 2, false, ControlType.ComboBox,
            new string[] { "Application Data", "Alert" })]
        public TLS13RecordInnerContentType InnerContentType
        {
            get { return innerContentType; }
            set
            {
                innerContentType = value;
                OnPropertyChanged("InnerContentType");
            }
        }

        [TaskPane("Padding Length",
            "Number of zero padding bytes appended after the inner content type during encryption.",
            null, 3, false, ControlType.NumericUpDown,
            ValidationType.RangeInteger, 0, 16623)]
        public int PaddingLength
        {
            get { return paddingLength; }
            set
            {
                paddingLength = value;
                OnPropertyChanged("PaddingLength");
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        public void Initialize()
        {
        }

        private void OnPropertyChanged(string name)
        {
            if (PropertyChanged != null)
            {
                PropertyChanged(this, new PropertyChangedEventArgs(name));
            }
        }
    }
}
