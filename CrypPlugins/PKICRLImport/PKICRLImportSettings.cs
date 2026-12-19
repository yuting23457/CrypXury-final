using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System.ComponentModel;

namespace CrypTool.Plugins.PKICRLImport
{
    public class PKICRLImportSettings : ISettings
    {
        private string importPath = "";
        private bool autoDetect = true;
        private bool showMetadata = true;

        [TaskPane("Import Path", "Path of the CrypXury .cxcrl file to import", null, 0, false, ControlType.TextBox)]
        public string ImportPath
        {
            get { return importPath; }
            set
            {
                importPath = value;
                OnPropertyChanged("ImportPath");
            }
        }

        [TaskPane("Auto Detect", "Detect CrypXury CRL files by content. When disabled, the extension must be .cxcrl.", null, 1, false, ControlType.CheckBox)]
        public bool AutoDetect
        {
            get { return autoDetect; }
            set
            {
                autoDetect = value;
                OnPropertyChanged("AutoDetect");
            }
        }

        [TaskPane("Show Metadata", "Include wrapper metadata in the summary output", null, 2, false, ControlType.CheckBox)]
        public bool ShowMetadata
        {
            get { return showMetadata; }
            set
            {
                showMetadata = value;
                OnPropertyChanged("ShowMetadata");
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
