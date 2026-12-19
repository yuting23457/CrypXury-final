using System.ComponentModel;
using CrypTool.PluginBase;


namespace CrypTool.Plugins.TLSRecordProtocol
{
    public class TLS12AttackerSettings : ISettings
    {
        // 定義三種模式：不攻擊、竄改資料、丟棄封包
        public enum AttackMode { None = 0, Tamper = 1, Drop = 2 }

        private AttackMode _attackType = AttackMode.Tamper; // 預設為竄改攻擊

        [TaskPane("Attack Type", "選擇要模擬的網路攻擊類型", null, 1, false, ControlType.ComboBox, new string[] { "None (正常傳輸)", "Tamper (竄改密文)", "Drop (丟棄封包)" })]
        public AttackMode AttackType
        {
            get { return _attackType; }
            set
            {
                if (_attackType != value)
                {
                    _attackType = value;
                    OnPropertyChanged("AttackType");
                }
            }
        }

        public event PropertyChangedEventHandler PropertyChanged;
        private void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        public void Initialize() { }
    }
}