using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLSRecordProtocol
{
    public class TLS12SessionStateImportSettings : ISettings
    {
        private string _importPath = string.Empty;

        // 控制項類型設為 OpenFileDialog，副檔名限制為自訂的 .cxtls12
        [TaskPane("Import Path", "選擇儲存 Session State 的檔案路徑", null, 1, false, ControlType.OpenFileDialog, FileExtension = "TLS 1.2 Session (*.cxtls12)|*.cxtls12")]
        public string ImportPath
        {
            get { return _importPath; }
            set
            {
                if (_importPath != value)
                {
                    _importPath = value;
                    OnPropertyChanged("ImportPath");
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