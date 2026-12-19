using CrypTool.PluginBase;
using System.ComponentModel;

namespace CrypTool.Plugins.TLS13SessionExport
{
    public class TLS13SessionExportSettings : ISettings
    {
        private string outputDirectory = "";
        private string fileName = "tls13-session";
        private bool overwriteExistingFile;
        private bool createDirectoryIfMissing = true;

        [TaskPane("Output Directory",
            "Directory where the sensitive .cxtls13 session-state file is written.",
            null, 0, false, ControlType.TextBox)]
        public string OutputDirectory
        {
            get { return outputDirectory; }
            set
            {
                outputDirectory = value ?? "";
                OnPropertyChanged("OutputDirectory");
            }
        }

        [TaskPane("File Name",
            "Output file name; .cxtls13 is appended when missing.",
            null, 1, false, ControlType.TextBox)]
        public string FileName
        {
            get { return fileName; }
            set
            {
                fileName = value ?? "";
                OnPropertyChanged("FileName");
            }
        }

        [TaskPane("Overwrite Existing File",
            "Allow atomic replacement of an existing .cxtls13 file.",
            null, 2, false, ControlType.CheckBox)]
        public bool OverwriteExistingFile
        {
            get { return overwriteExistingFile; }
            set
            {
                overwriteExistingFile = value;
                OnPropertyChanged("OverwriteExistingFile");
            }
        }

        [TaskPane("Create Directory If Missing",
            "Create the output directory when it does not exist.",
            null, 3, false, ControlType.CheckBox)]
        public bool CreateDirectoryIfMissing
        {
            get { return createDirectoryIfMissing; }
            set
            {
                createDirectoryIfMissing = value;
                OnPropertyChanged("CreateDirectoryIfMissing");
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
