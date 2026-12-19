using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLS12Handshake
{
    public class TLS12KeyExchangeSettings : ISettings
    {
        private int _mode = 1; // 預設為 Strong
        private bool _includeRandom = true;

        [TaskPane("Mode", "選擇金鑰交換模式", null, 1, false, ControlType.ComboBox, new string[] { "Basic", "Strong" })]
        public int Mode
        {
            get { return _mode; }
            set
            {
                if (_mode != value)
                {
                    _mode = value;
                    OnPropertyChanged("Mode");
                }
            }
        }

        [TaskPane("Include Random", "是否在運算中包含雙方隨機數", null, 2, false, ControlType.CheckBox)]
        public bool IncludeRandom
        {
            get { return _includeRandom; }
            set
            {
                if (_includeRandom != value)
                {
                    _includeRandom = value;
                    OnPropertyChanged("IncludeRandom");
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