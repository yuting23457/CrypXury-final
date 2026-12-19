using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLS12Handshake
{
    public class TLSClientHelloSettings : ISettings
    {
        private int _offer1 = 0;
        private int _offer2 = 1;
        private int _offer3 = 4;

        [TaskPane("1. 提議演算法 1", "請選擇 Client 支援的密碼套件", null, 1, false, ControlType.ComboBox,
            new string[] { "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA", "無 (None)" })]
        public int Offer1
        {
            get { return _offer1; }
            set { if (_offer1 != value) { _offer1 = value; OnPropertyChanged("Offer1"); } }
        }

        [TaskPane("2. 提議演算法 2", "請選擇 Client 支援的密碼套件", null, 2, false, ControlType.ComboBox,
            new string[] { "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA", "無 (None)" })]
        public int Offer2
        {
            get { return _offer2; }
            set { if (_offer2 != value) { _offer2 = value; OnPropertyChanged("Offer2"); } }
        }

        [TaskPane("3. 提議演算法 3", "請選擇 Client 支援的密碼套件", null, 3, false, ControlType.ComboBox,
            new string[] { "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA", "無 (None)" })]
        public int Offer3
        {
            get { return _offer3; }
            set { if (_offer3 != value) { _offer3 = value; OnPropertyChanged("Offer3"); } }
        }

        public event PropertyChangedEventHandler PropertyChanged;
        public void Initialize() { }
        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }
    }
}