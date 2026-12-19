using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.PKICertificateExport
{
    public class PKICertificateExportSettings : ISettings
    {
        private string outputDirectory = "";
        private string fileName = "certificate";
        private bool overwriteExistingFile;
        private bool createDirectoryIfMissing = true;
        private bool includeMetadataHeader = true;

        [TaskPane("Output Directory", "Directory where the .cxcert file is written", null, 0, false, ControlType.TextBox)]
        public string OutputDirectory
        {
            get => outputDirectory;
            set
            {
                outputDirectory = value;
                OnPropertyChanged("OutputDirectory");
            }
        }

        [TaskPane("File Name", "Output file name; .cxcert is appended when missing", null, 1, false, ControlType.TextBox)]
        public string FileName
        {
            get => fileName;
            set
            {
                fileName = value;
                OnPropertyChanged("FileName");
            }
        }

        [TaskPane("Overwrite Existing File", "Allow overwriting an existing .cxcert file", null, 2, false, ControlType.CheckBox)]
        public bool OverwriteExistingFile
        {
            get => overwriteExistingFile;
            set
            {
                overwriteExistingFile = value;
                OnPropertyChanged("OverwriteExistingFile");
            }
        }

        [TaskPane("Create Directory If Missing", "Create the output directory when it does not exist", null, 3, false, ControlType.CheckBox)]
        public bool CreateDirectoryIfMissing
        {
            get => createDirectoryIfMissing;
            set
            {
                createDirectoryIfMissing = value;
                OnPropertyChanged("CreateDirectoryIfMissing");
            }
        }

        [TaskPane("Include Metadata Header", "Wrap the certificate text in a CrypXury .cxcert metadata envelope", null, 4, false, ControlType.CheckBox)]
        public bool IncludeMetadataHeader
        {
            get => includeMetadataHeader;
            set
            {
                includeMetadataHeader = value;
                OnPropertyChanged("IncludeMetadataHeader");
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;

        public void Initialize() { }

        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }
    }
}
