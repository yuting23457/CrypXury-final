using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.PKICRLExport
{
    public class PKICRLExportSettings : ISettings
    {
        private string outputDirectory = "";
        private string fileName = "crl";
        private bool overwriteExistingFile;
        private bool createDirectoryIfMissing = true;
        private bool includeMetadataHeader = true;

        [TaskPane("Output Directory", "Directory where the .cxcrl file is written", null, 0, false, ControlType.TextBox)]
        public string OutputDirectory
        {
            get { return outputDirectory; }
            set
            {
                outputDirectory = value;
                OnPropertyChanged("OutputDirectory");
            }
        }

        [TaskPane("File Name", "Output file name; .cxcrl is appended when missing", null, 1, false, ControlType.TextBox)]
        public string FileName
        {
            get { return fileName; }
            set
            {
                fileName = value;
                OnPropertyChanged("FileName");
            }
        }

        [TaskPane("Overwrite Existing File", "Allow overwriting an existing .cxcrl file", null, 2, false, ControlType.CheckBox)]
        public bool OverwriteExistingFile
        {
            get { return overwriteExistingFile; }
            set
            {
                overwriteExistingFile = value;
                OnPropertyChanged("OverwriteExistingFile");
            }
        }

        [TaskPane("Create Directory If Missing", "Create the output directory when it does not exist", null, 3, false, ControlType.CheckBox)]
        public bool CreateDirectoryIfMissing
        {
            get { return createDirectoryIfMissing; }
            set
            {
                createDirectoryIfMissing = value;
                OnPropertyChanged("CreateDirectoryIfMissing");
            }
        }

        [TaskPane("Include Metadata Header", "Wrap the CRL list in a CrypXury .cxcrl metadata envelope", null, 4, false, ControlType.CheckBox)]
        public bool IncludeMetadataHeader
        {
            get { return includeMetadataHeader; }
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
            if (PropertyChanged != null)
            {
                PropertyChanged(this, new PropertyChangedEventArgs(name));
            }
        }
    }
}
