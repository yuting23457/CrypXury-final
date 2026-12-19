using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.PKIStandardCertificateExport
{
    public class PKIStandardCertificateExportSettings : ISettings
    {
        private StandardExportFormat exportFormat = StandardExportFormat.DER;
        private string fileName = "certificate";
        private string outputDirectory = "";
        private bool overwriteExistingFile;
        private bool createDirectoryIfMissing = true;

        [TaskPane("Export Format", "Standard X.509 certificate file format", null, 0, false, ControlType.ComboBox, new[] { "DER", "CER", "PEM" })]
        public StandardExportFormat ExportFormat
        {
            get { return exportFormat; }
            set
            {
                exportFormat = value;
                OnPropertyChanged("ExportFormat");
            }
        }

        [TaskPane("File Name", "Output file name; the selected certificate extension is appended when missing", null, 1, false, ControlType.TextBox)]
        public string FileName
        {
            get { return fileName; }
            set
            {
                fileName = value;
                OnPropertyChanged("FileName");
            }
        }

        [TaskPane("Output Directory", "Directory where the standard certificate file is written", null, 2, false, ControlType.TextBox)]
        public string OutputDirectory
        {
            get { return outputDirectory; }
            set
            {
                outputDirectory = value;
                OnPropertyChanged("OutputDirectory");
            }
        }

        [TaskPane("Overwrite Existing File", "Allow overwriting an existing certificate file", null, 3, false, ControlType.CheckBox)]
        public bool OverwriteExistingFile
        {
            get { return overwriteExistingFile; }
            set
            {
                overwriteExistingFile = value;
                OnPropertyChanged("OverwriteExistingFile");
            }
        }

        [TaskPane("Create Directory If Missing", "Create the output directory when it does not exist", null, 4, false, ControlType.CheckBox)]
        public bool CreateDirectoryIfMissing
        {
            get { return createDirectoryIfMissing; }
            set
            {
                createDirectoryIfMissing = value;
                OnPropertyChanged("CreateDirectoryIfMissing");
            }
        }

        public enum StandardExportFormat
        {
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
