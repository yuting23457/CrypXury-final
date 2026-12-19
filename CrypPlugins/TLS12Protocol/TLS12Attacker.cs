using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.ComponentModel;
using System.Windows.Controls;

namespace CrypTool.Plugins.TLSRecordProtocol
{
    [Author("CrypXplore Team", "your_email@example.com", "National Taichung University of Education", "")]
    [PluginInfo("TLS 1.2 Attacker", "模擬中間人攻擊，可攔截並竄改或丟棄 TLS 封包。", "", new string[] { "TLS12Protocol/images/TLSRecordProtocol.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class TLS12Attacker : ICrypComponent
    {
        private TLS12AttackerSettings _settings = new TLS12AttackerSettings();
        private byte[] _inputData;
        private byte[] _outputData;

        public ISettings Settings => _settings;

        [PropertyInfo(Direction.InputData, "傳入密文", "被攔截的原始 TLS 密文")]
        public byte[] InputData
        {
            get { return _inputData; }
            set { _inputData = value; OnPropertyChanged("InputData"); }
        }

        [PropertyInfo(Direction.OutputData, "輸出密文", "經過攻擊者處理後的密文")]
        public byte[] OutputData
        {
            get { return _outputData; }
            set { _outputData = value; OnPropertyChanged("OutputData"); }
        }

        public void Execute()
        {
            ProgressChanged(0, 100);
            if (_inputData == null || _inputData.Length == 0) return;

            switch (_settings.AttackType)
            {
                case TLS12AttackerSettings.AttackMode.None:
                    // 正常傳輸：原封不動送過去
                    OutputData = _inputData;
                    GuiLogMessage("駭客監聽中：封包已放行 (No attack)。", NotificationLevel.Info);
                    break;

                case TLS12AttackerSettings.AttackMode.Tamper:
                    // 竄改攻擊：只微微修改最後一個 Byte 的「1 個 Bit」(XOR 0x01)
                    byte[] tampered = new byte[_inputData.Length];
                    Buffer.BlockCopy(_inputData, 0, tampered, 0, _inputData.Length);

                    // 只翻轉最後一個位元的最小改變
                    tampered[tampered.Length - 1] ^= 0x01;

                    OutputData = tampered;
                    GuiLogMessage("🚨 攻擊成功：封包已遭微小竄改 (只改變 1 bit)！", NotificationLevel.Warning);
                    break;

                case TLS12AttackerSettings.AttackMode.Drop:
                    // 丟棄封包：不全部清空，而是「只丟掉最後 1 個 Byte」，模擬真實的網路傳輸截斷
                    if (_inputData.Length > 0)
                    {
                        byte[] dropped = new byte[_inputData.Length - 1];
                        Buffer.BlockCopy(_inputData, 0, dropped, 0, _inputData.Length - 1);
                        OutputData = dropped;
                    }
                    else
                    {
                        OutputData = new byte[0];
                    }
                    GuiLogMessage("🚨 攻擊成功：封包尾端遺失了 1 個 Byte！", NotificationLevel.Warning);
                    break;
            }
            ProgressChanged(100, 100);
        }

        #region ICrypComponent Boilerplate
        public void PreExecution() { _inputData = null; _outputData = null; }
        public void PostExecution() { }
        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }
        public UserControl Presentation => null;

        public event PropertyChangedEventHandler PropertyChanged;
        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;

        private void OnPropertyChanged(string name) => EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        private void ProgressChanged(double value, double max) => EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        private void GuiLogMessage(string message, NotificationLevel logLevel) => EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        #endregion
    }
}