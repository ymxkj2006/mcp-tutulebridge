
$env:LIB=''
$code = @"
using System; using System.Drawing; using System.IO; using System.Runtime.InteropServices;
public class X {
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern uint PrivateExtractIcons(string f,int idx,int cx,int cy,IntPtr[] icons,uint[] ids,uint n,uint flags);
 public static void Save(string exe,int size,string outp){
   IntPtr[] icons=new IntPtr[1]; uint[] ids=new uint[1];
   uint r=PrivateExtractIcons(exe,0,size,size,icons,ids,1,0);
   if(r==0||icons[0]==IntPtr.Zero) throw new Exception("extract fail");
   using(Icon ico=Icon.FromHandle(icons[0])) using(Bitmap bmp=ico.ToBitmap()) bmp.Save(outp,System.Drawing.Imaging.ImageFormat.Png);
 }
}
"@
Add-Type -TypeDefinition $code -ReferencedAssemblies System.Drawing -WarningAction SilentlyContinue -ErrorAction SilentlyContinue
[X]::Save('M:\BaiduNetdiskDownload\openclaw环境安装工具\U盘版本快捷方式\antigravity\AntigravityUSBManager.exe',256,'M:\code_project\tutulebridge\assets\rabbit.png')
