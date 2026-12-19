using CrypTool.PluginBase;
using System.ComponentModel;

namespace CrypTool.Plugins.EEA
{
    public class EEASettings : ISettings
    {
        #region Private Variables

        private bool _exampleSetting = true;

        #endregion

        #region TaskPane Settings

        [TaskPane("ExampleSettingCaption", "ExampleSettingTooltip", null, 1, false, ControlType.CheckBox)]
        public bool ExampleSetting
        {
            get => _exampleSetting;
            set
            {
                if (_exampleSetting != value)
                {
                    _exampleSetting = value;
                    OnPropertyChanged("ExampleSetting");
                }
            }
        }

        #endregion

        #region Events

        public event PropertyChangedEventHandler PropertyChanged;

        protected void OnPropertyChanged(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        #endregion

        public void Initialize() {}
    }
}
