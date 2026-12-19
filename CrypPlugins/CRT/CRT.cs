using CrypTool.PluginBase;
using CrypTool.PluginBase.Miscellaneous;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Windows.Controls;

using CRT.Properties;
using System.Linq;


namespace CrypTool.Plugins.CRT
{
    [Author("Anonymous", "coredevs@cryptool.org", "CrypTool 2 Team", "https://www.cryptool.org")]
    [PluginInfo("CRT.Properties.Resources", "PluginCaption", "PluginTooltip", "CRT/userdoc.xml", new[] { "CRT/images/CRT.png" })]
    [ComponentCategory(ComponentCategory.ToolsMisc)]
    public class CRT : ICrypComponent
    {
        #region Private Variables

        private readonly CRTSettings _settings = new CRTSettings();

        #endregion

        #region Data Properties

       
        [PropertyInfo(Direction.InputData, "ModuliCaption", "ModuliTooltip", true)]
        public string Moduli
        {
            get;
            set;
        }

      
        [PropertyInfo(Direction.InputData, "RemaindersCaption", "RemaindersTooltip", true)]
        public string Remainders
        {
            get;
            set;
        }

        [PropertyInfo(Direction.OutputData, "ResultCaption", "ResultTooltip")]
        public int Result
        {
            get;
            set;
        }

        #endregion

        #region IPlugin Members

        public ISettings Settings
        {
            get { return _settings; }
        }

       
        public UserControl Presentation
        {
            get { return null; }
        }

       
        public void PreExecution()
        {
        }

        
        public void Execute()
        {
            ProgressChanged(0, 1);

            if (string.IsNullOrEmpty(Moduli) || string.IsNullOrEmpty(Remainders))
            {
                GuiLogMessage("Invalid input: Moduli and Remainders must be non-null.", NotificationLevel.Error);
                return;
            }

            try
            {
                List<int> moduliList = Moduli.Split(',').Select(int.Parse).ToList();
                List<int> remaindersList = Remainders.Split(',').Select(int.Parse).ToList();

                if (moduliList.Count != remaindersList.Count)
                {
                    GuiLogMessage("Invalid input: Moduli and Remainders must be of the same length.", NotificationLevel.Error);
                    return;
                }

                Result = SolveCRT(moduliList, remaindersList);
                OnPropertyChanged("Result");
            }
            catch (Exception ex)
            {
                GuiLogMessage($"Error during execution: {ex.Message}", NotificationLevel.Error);
            }

            ProgressChanged(1, 1);
        }

        
        public void PostExecution()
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
        }

        #endregion

        #region Event Handling

#pragma warning disable CS0067
        public event StatusChangedEventHandler OnPluginStatusChanged;
#pragma warning restore CS0067 

        public event GuiLogNotificationEventHandler OnGuiLogNotificationOccured;

        public event PluginProgressChangedEventHandler OnPluginProgressChanged;

        public event PropertyChangedEventHandler PropertyChanged;

        private void GuiLogMessage(string message, NotificationLevel logLevel)
        {
            EventsHelper.GuiLogMessage(OnGuiLogNotificationOccured, this, new GuiLogEventArgs(message, this, logLevel));
        }

        private void OnPropertyChanged(string name)
        {
            EventsHelper.PropertyChanged(PropertyChanged, this, new PropertyChangedEventArgs(name));
        }

        private void ProgressChanged(double value, double max)
        {
            EventsHelper.ProgressChanged(OnPluginProgressChanged, this, new PluginProgressEventArgs(value, max));
        }

        #endregion

        #region CRT Algorithm

        private int SolveCRT(List<int> moduli, List<int> remainders)
        {
            int prod = 1;
            foreach (var mod in moduli)
                prod *= mod;

            int result = 0;
            for (int i = 0; i < moduli.Count; i++)
            {
                int pp = prod / moduli[i];
                result += remainders[i] * ModularInverse(pp, moduli[i]) * pp;
            }
            return result % prod;
        }

        private int ModularInverse(int a, int mod)
        {
            int m0 = mod, t, q;
            int x0 = 0, x1 = 1;

            if (mod == 1)
                return 0;

            while (a > 1)
            {
                q = a / mod;
                t = mod;
                mod = a % mod;
                a = t;
                t = x0;
                x0 = x1 - q * x0;
                x1 = t;
            }
            if (x1 < 0)
                x1 += m0;

            return x1;
        }

        #endregion
    }
}
