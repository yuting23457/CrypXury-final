/*
   Copyright 2008-2022 CrypTool Team

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/
using CrypTool.PluginBase;
using CrypTool.PluginBase.IO;
using System;
using System.IO;
using System.Windows;
using System.Windows.Controls;

namespace Startcenter.Controls
{
    /// <summary>
    /// Interaction logic for ExternalResourceButtons.xaml
    /// </summary>
    [CrypTool.PluginBase.Attributes.Localization("Startcenter.Properties.Resources")]
    public partial class ExternalResourceButtonsControl : UserControl
    {
#pragma warning disable CS0067 // 事件 'ExternalResourceButtonsControl.OnOpenEditor' 從未使用過
        public event OpenEditorHandler OnOpenEditor;
#pragma warning restore CS0067 // 事件 'ExternalResourceButtonsControl.OnOpenEditor' 從未使用過

        public ExternalResourceButtonsControl()
        {
            InitializeComponent();
        }

        private void CTO_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                System.Diagnostics.Process.Start("https://www.cryptool.org/en/cto/");
            }
            catch (Exception)
            {
                //do nothing
            }
        }

        private void CT1_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                System.Diagnostics.Process.Start("https://www.cryptool.org/en/ct1/");
            }
            catch (Exception)
            {
                //do nothing
            }
        }

        private void CT2_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                System.Diagnostics.Process.Start("https://www.cryptool.org/en/ct2/");
            }
            catch (Exception)
            {
                //do nothing
            }
        }

        private void JCT_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                System.Diagnostics.Process.Start("https://www.cryptool.org/en/jct/");
            }
            catch (Exception)
            {
                //do nothing
            }
        }

        private void YouTubeButton_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                //open the CrypTool 2's YouTube channel in the default browser
                // System.Diagnostics.Process.Start(Properties.Resources.CTBookURL);
                System.Diagnostics.Process.Start("https://www.youtube.com/channel/UC8_FqvQWJfZYxcSoEJ5ob-Q");
            }
            catch (Exception)
            {
                //do nothing
            }
        }

        private void OtherPlatforms_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                System.Diagnostics.Process.Start("https://www.cryptool.org/en/functions/");
            }
            catch (Exception)
            {
                //do nothing
            }
        }
    }
}
