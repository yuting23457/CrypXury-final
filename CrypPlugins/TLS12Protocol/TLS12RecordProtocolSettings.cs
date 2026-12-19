using System.ComponentModel;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;

namespace CrypTool.Plugins.TLSRecordProtocol
{
    public class TLS12RecordProtocolSettings : ISettings
    {
        #region Enums

        public enum CipherAlgorithm
        {
            AES_GCM,
            AES_CBC,
            RC4_128,
            ChaCha20_Poly1305
        }

        public enum ActionType
        {
            Encrypt,
            Decrypt
        }

        // 新增：Content Type 的下拉選單選項
        public enum ContentTypeEnum
        {
            ApplicationData,
            Alert,
            Handshake,
            ChangeCipherSpec
        }

        #endregion

        #region Private Variables

        private CipherAlgorithm _selectedCipher = CipherAlgorithm.AES_GCM;
        private ActionType _action = ActionType.Encrypt;
        private ContentTypeEnum _contentType = ContentTypeEnum.ApplicationData; // 預設為一般資料

        #endregion

        #region TaskPane Settings

        [TaskPane(
            "Encryption Algorithm",
            "Select the bulk cipher algorithm for the record",
            null,
            1,
            false,
            ControlType.ComboBox,
            new string[] {
                "AES-GCM (128/256 bits)",
                "AES-CBC (128/256 bits)",
                "RC4-128 (128 bits)",
                "ChaCha20-Poly1305 (256 bits)"
            })]
        public CipherAlgorithm SelectedCipher
        {
            get { return _selectedCipher; }
            set
            {
                if (_selectedCipher != value)
                {
                    _selectedCipher = value;
                    OnPropertyChanged("SelectedCipher");
                }
            }
        }

        [TaskPane(
            "Action",
            "Select Encrypt or Decrypt",
            null,
            2,
            false,
            ControlType.ComboBox,
            new string[] { "Encrypt", "Decrypt" })]
        public ActionType Action
        {
            get { return _action; }
            set
            {
                if (_action != value)
                {
                    _action = value;
                    OnPropertyChanged("Action");
                }
            }
        }

        // 新增：將 Content Type 放進介面
        [TaskPane(
            "Content Type (封包類型)",
            "選擇此紀錄層要封裝的資料類型 (例如 Alert = 21)",
            null,
            3,
            false,
            ControlType.ComboBox,
            new string[] { "Application Data (23)", "Alert (21)", "Handshake (22)", "Change Cipher Spec (20)" })]
        public ContentTypeEnum ContentType
        {
            get { return _contentType; }
            set
            {
                if (_contentType != value)
                {
                    _contentType = value;
                    OnPropertyChanged("ContentType");
                }
            }
        }

        #endregion

        #region INotifyPropertyChanged Members

        public event PropertyChangedEventHandler PropertyChanged;

        private void OnPropertyChanged(string propertyName)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, propertyName);
        }

        #endregion

        #region ISettings Members

        public void Initialize() { }

        #endregion
    }
}