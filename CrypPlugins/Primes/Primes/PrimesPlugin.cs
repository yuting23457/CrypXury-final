using CrypTool.PluginBase;
using Primes.WpfVisualization;

namespace Primes
{
    [Author("Timo Eckhardt", "T-Eckhardt@gmx.de", "Uni Siegen", "http://www.uni-siegen.de")]
    [PluginInfo("Primes.Properties.Resources", "PluginCaption", "PluginTooltip", "Primes/DetailedDescription/doc.xml", "Primes/PrimesPlugin.png")]
    [FunctionList("FL_F_factorization", "FL_P_bruteforce")]
    [FunctionList("FL_F_factorization", "FL_P_qs")]
    [FunctionList("FL_F_primalitytest", "FL_P_eratosthenes")]
    [FunctionList("FL_F_primalitytest", "FL_P_millerrabin")]
    [FunctionList("FL_F_primalitytest", "FL_P_atkin")]
    [FunctionList("FL_F_primegeneration", "FL_P_primegeneration")]
    [FunctionList("FL_F_primedistribution", "FL_P_numberline")]
    [FunctionList("FL_F_primedistribution", "FL_P_numbergrid")]
    [FunctionList("FL_F_primedistribution", "FL_P_numberofprimes")]
    [FunctionList("FL_F_primedistribution", "FL_P_ulam")]
    [FunctionList("FL_F_numbertheory", "FL_P_powering_iteratingexponent")]
    [FunctionList("FL_F_numbertheory", "FL_P_powering_iteratingbase")]
    [FunctionList("FL_F_numbertheory", "FL_P_numbertheoryfunctions")]
    [FunctionList("FL_F_numbertheory", "FL_P_primitiveroots")]
    [FunctionList("FL_F_numbertheory", "FL_P_goldbach")]
    public class PrimesPlugin : ICrypTutorial
    {
        #region IPlugin Members

        private PrimesControl m_PrimesPlugin = null;
#pragma warning disable CS0067 // 事件 'PrimesPlugin.OnPluginStatusChanged' 從未使用過
        public event CrypTool.PluginBase.StatusChangedEventHandler OnPluginStatusChanged;
#pragma warning restore CS0067 // 事件 'PrimesPlugin.OnPluginStatusChanged' 從未使用過

#pragma warning disable CS0067 // 事件 'PrimesPlugin.OnGuiLogNotificationOccured' 從未使用過
        public event CrypTool.PluginBase.GuiLogNotificationEventHandler OnGuiLogNotificationOccured;
#pragma warning restore CS0067 // 事件 'PrimesPlugin.OnGuiLogNotificationOccured' 從未使用過

#pragma warning disable CS0067 // 事件 'PrimesPlugin.OnPluginProgressChanged' 從未使用過
        public event CrypTool.PluginBase.PluginProgressChangedEventHandler OnPluginProgressChanged;
#pragma warning restore CS0067 // 事件 'PrimesPlugin.OnPluginProgressChanged' 從未使用過

        public CrypTool.PluginBase.ISettings Settings => null;

        public System.Windows.Controls.UserControl Presentation
        {
            get
            {
                if (m_PrimesPlugin == null)
                {
                    m_PrimesPlugin = new PrimesControl();
                }

                return m_PrimesPlugin;
            }
        }

        public void Execute()
        {
        }

        public void Stop()
        {
        }

        public void Initialize()
        {
        }

        public void Dispose()
        {
            if (m_PrimesPlugin != null)
            {
                m_PrimesPlugin.Dispose();
            }
        }

        #endregion

        #region INotifyPropertyChanged Members

#pragma warning disable CS0067 // 事件 'PrimesPlugin.PropertyChanged' 從未使用過
        public event System.ComponentModel.PropertyChangedEventHandler PropertyChanged;
#pragma warning restore CS0067 // 事件 'PrimesPlugin.PropertyChanged' 從未使用過

        #endregion
    }
}