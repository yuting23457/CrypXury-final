using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLS12Handshake
{
    public class TLS12ServerHelloSettings : ISettings
    {
        // 預設值：0=ECDHE-256, 1=ECDHE-128, 4=RSA-CBC
        private int _priority1 = 0;
        private int _priority2 = 1;
        private int _priority3 = 4;

        // 供 TaskPane 顯示的選項陣列
        private readonly string[] _cipherOptions = new string[]
        {
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            "無 (None)"
        };

        [TaskPane("1. 第一優先演算法", "請選擇優先級別最高的密碼套件", null, 1, false, ControlType.ComboBox,
            new string[] { "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA", "無 (None)" })]
        public int Priority1
        {
            get { return _priority1; }
            set { if (_priority1 != value) { _priority1 = value; OnPropertyChanged("Priority1"); } }
        }

        [TaskPane("2. 第二優先演算法", "請選擇優先級別第二的密碼套件", null, 2, false, ControlType.ComboBox,
            new string[] { "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA", "無 (None)" })]
        public int Priority2
        {
            get { return _priority2; }
            set { if (_priority2 != value) { _priority2 = value; OnPropertyChanged("Priority2"); } }
        }

        [TaskPane("3. 第三優先演算法", "請選擇優先級別第三的密碼套件", null, 3, false, ControlType.ComboBox,
            new string[] { "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA", "無 (None)" })]
        public int Priority3
        {
            get { return _priority3; }
            set { if (_priority3 != value) { _priority3 = value; OnPropertyChanged("Priority3"); } }
        }

        public event PropertyChangedEventHandler PropertyChanged;
        public void Initialize() { }
        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }
    }
}