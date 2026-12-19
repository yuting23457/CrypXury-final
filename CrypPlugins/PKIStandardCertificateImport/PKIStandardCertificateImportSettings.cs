using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.PKIStandardCertificateImport
{
    public class PKIStandardCertificateImportSettings : ISettings
    {
        private string importPath = "";
        private StandardImportFormat importFormat = StandardImportFormat.AutoDetect;
        private bool showCertificateDetails = true;

        [TaskPane("Import Path", "Path of the standard X.509 certificate file to import", null, 0, false, ControlType.TextBox)]
        public string ImportPath
        {
            get { return importPath; }
            set
            {
                importPath = value;
                OnPropertyChanged("ImportPath");
            }
        }

        [TaskPane("Import Format", "Certificate input format. Auto Detect checks file content before extension.", null, 1, false, ControlType.ComboBox, new[] { "Auto Detect", "DER", "CER", "PEM" })]
        public StandardImportFormat ImportFormat
        {
            get { return importFormat; }
            set
            {
                importFormat = value;
                OnPropertyChanged("ImportFormat");
            }
        }

        [TaskPane("Show Certificate Details", "Include selected extension details in the summary output", null, 2, false, ControlType.CheckBox)]
        public bool ShowCertificateDetails
        {
            get { return showCertificateDetails; }
            set
            {
                showCertificateDetails = value;
                OnPropertyChanged("ShowCertificateDetails");
            }
        }

        public enum StandardImportFormat
        {
            AutoDetect,
            DER,
            CER,
            PEM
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
