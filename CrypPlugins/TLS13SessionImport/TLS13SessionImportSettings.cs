using CrypTool.PluginBase;
using System.ComponentModel;

namespace CrypTool.Plugins.TLS13SessionImport
{
    public class TLS13SessionImportSettings : ISettings
    {
        private string importPath = "";

        [TaskPane("Import Path",
            "Path of the sensitive CrypXury TLS 1.3 session-state (.cxtls13) file.",
            null, 0, false, ControlType.TextBox)]
        public string ImportPath
        {
            get { return importPath; }
            set
            {
                importPath = value ?? "";
                OnPropertyChanged("ImportPath");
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
