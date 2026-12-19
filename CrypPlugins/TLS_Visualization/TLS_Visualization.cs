using System;
using System.ComponentModel;
using System.Windows.Controls;
using CrypTool.PluginBase;
using CrypTool.PluginBase.Attributes;
using CrypTool.PluginBase.Miscellaneous;
namespace CrypTool.Plugins.TLS_Visualization
{
    [Author("Your Name", "your.email@domain.com", "Your Institute", "https://cryptool.org/")]
    [PluginInfo("TLS Visualization", "Interactive TLS simulator", "", new string[] { "TLS_Visualization/images/icon.png" })]

    [ComponentCategory(ComponentCategory.Protocols)]
    public class TLS_Visualization : ICrypComponent
    {
        private TlsPresentation _presentation;

        public ISettings Settings => null;

        // 破解 2：延遲載入 (Lazy Load) UI。等 CT2 真的需要顯示畫面時，才去 new 介面
        public UserControl Presentation
        {
            get
            {
                if (_presentation == null)
                {
                    _presentation = new TlsPresentation();
                }
                return _presentation;
            }
        }

        // --- 以下是 ICrypComponent 必須包含的方法 ---
        public void PreExecution() { }
        public void Execute() { }
        public void PostExecution() { }
        public void Stop() { }
        public void Initialize() { }
        public void Dispose() { }

        public event StatusChangedEventHandler OnPluginStatusChanged;
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
        public event PropertyChangedEventHandler PropertyChanged;
    }
}