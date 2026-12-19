using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.PKIStandardCRLImport
{
    public class PKIStandardCRLImportSettings : ISettings
    {
        private string importPath = "";
        private StandardCrlImportFormat importFormat = StandardCrlImportFormat.AutoDetect;
        private bool showRevokedEntries = true;

        [TaskPane("Import Path", "Path of the standard X.509 CRL file to import", null, 0, false, ControlType.TextBox)]
        public string ImportPath
        {
            get { return importPath; }
            set
            {
                importPath = value;
                OnPropertyChanged("ImportPath");
            }
        }

        [TaskPane("Import Format", "CRL input format. Auto Detect checks file content before extension.", null, 1, false, ControlType.ComboBox, new[] { "Auto Detect", "DER CRL", "PEM CRL" })]
        public StandardCrlImportFormat ImportFormat
        {
            get { return importFormat; }
            set
            {
                importFormat = value;
                OnPropertyChanged("ImportFormat");
            }
        }

        [TaskPane("Show Revoked Entries", "Show revoked certificate entries in the summary and presentation", null, 2, false, ControlType.CheckBox)]
        public bool ShowRevokedEntries
        {
            get { return showRevokedEntries; }
            set
            {
                showRevokedEntries = value;
                OnPropertyChanged("ShowRevokedEntries");
            }
        }

        public enum StandardCrlImportFormat
        {
            AutoDetect,
            DerCrl,
            PemCrl
        }

        public event PropertyChangedEventHandler PropertyChanged;

        public void Initialize() { }

        private void OnPropertyChanged(string name)
        {
            if (PropertyChanged != null)
            {
                PropertyChanged(this, new PropertyChangedEventArgs(name));
            }
        }
    }
}
