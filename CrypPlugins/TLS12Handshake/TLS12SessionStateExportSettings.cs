using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLSRecordProtocol
{
    public class TLS12SessionStateExportSettings : ISettings
    {
        private string _exportPath = string.Empty;

        [TaskPane("Export Path", "選擇要儲存 Session State 的路徑與檔名", null, 1, false, ControlType.SaveFileDialog, FileExtension = "TLS 1.2 Session (*.cxtls12)|*.cxtls12")]
        public string ExportPath
        {
            get { return _exportPath; }
            set
            {
                if (_exportPath != value)
                {
                    _exportPath = value;
                    OnPropertyChanged("ExportPath");
                }
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;
        public void Initialize() { }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }
    }
}