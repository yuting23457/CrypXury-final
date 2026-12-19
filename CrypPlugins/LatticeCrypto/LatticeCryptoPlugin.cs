using CrypTool.PluginBase;
using LatticeCrypto.Views;

namespace LatticeCrypto
{
    [Author("Eric Schmeck", "eric.schmeck@gmx.de", "Universität Siegen", "http://www.uni-siegen.de")]
    [PluginInfo("LatticeCrypto.Properties.Resources", "PluginCaption", "PluginTooltip", "LatticeCrypto/DetailedDescription/doc.xml", "LatticeCrypto/LatticeCryptoPlugin.png")]
    [FunctionList("FL_F_cryptanalysis", "FL_P_merkle")]
    [FunctionList("FL_F_cryptanalysis", "FL_P__RSA")]
    [FunctionList("FL_F_cryptography", "FL_P_GGH")]
    [FunctionList("FL_F_cryptography", "FL_P_LWE")]
    [FunctionList("FL_F_problems", "FL_P_gauss")]
    [FunctionList("FL_F_problems", "FL_P_LLL")]
    [FunctionList("FL_F_problems", "FL_P_next")]

    public class LatticeCryptoPlugin : ICrypTutorial
    {
        private LatticeCryptoMain latticeCryptoMain;

        //public LatticeCryptoPlugin()
        //{
        //    //GuiLogMsgHandOff.getInstance().OnGuiLogMsgSend += GuiLogMessage; // bei weiterleitung registrieren
        //}

        #region EventHandler

#pragma warning disable CS0067 // 事件 'LatticeCryptoPlugin.OnGuiLogNotificationOccured' 從未使用過
        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
#pragma warning restore CS0067 // 事件 'LatticeCryptoPlugin.OnGuiLogNotificationOccured' 從未使用過
#pragma warning disable CS0067 // 事件 'LatticeCryptoPlugin.OnPluginProgressChanged' 從未使用過
        public event PluginProgressChangedEventHandler OnPluginProgressChanged;
#pragma warning restore CS0067 // 事件 'LatticeCryptoPlugin.OnPluginProgressChanged' 從未使用過
#pragma warning disable CS0067 // 事件 'LatticeCryptoPlugin.OnPluginStatusChanged' 從未使用過
        public event StatusChangedEventHandler OnPluginStatusChanged;
#pragma warning restore CS0067 // 事件 'LatticeCryptoPlugin.OnPluginStatusChanged' 從未使用過
#pragma warning disable CS0067 // 事件 'LatticeCryptoPlugin.PropertyChanged' 從未使用過
        public event System.ComponentModel.PropertyChangedEventHandler PropertyChanged;
#pragma warning restore CS0067 // 事件 'LatticeCryptoPlugin.PropertyChanged' 從未使用過

        #endregion

        //private void GuiLogMessage(string message, NotificationLevel logLevel)
        //{            
        //    EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, message, logLevel); 
        //}

        #region IPlugin Member

        public void Dispose()
        {
            //if (latticeCryptoPlugin != null)
            //    latticeCryptoPlugin.Dispose();
        }

        public void Execute()
        {
            //throw new NotImplementedException();
        }

        public void Initialize()
        {
            //throw new NotImplementedException();
        }

        public void Stop()
        {
            //throw new NotImplementedException();
        }

        public System.Windows.Controls.UserControl Presentation => latticeCryptoMain ?? (latticeCryptoMain = new LatticeCryptoMain());

        public ISettings Settings => null;

        #endregion
    }
}
