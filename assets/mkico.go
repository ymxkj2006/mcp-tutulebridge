
package main
import("bytes";"encoding/binary";"fmt";"image";"image/color";"image/png";"os")
func resize(src image.Image,size int) image.Image{
 b:=src.Bounds(); sw,sh:=b.Dx(),b.Dy(); dst:=image.NewRGBA(image.Rect(0,0,size,size))
 for y:=0;y<size;y++{for x:=0;x<size;x++{
   fx:=float64(x)*float64(sw)/float64(size); fy:=float64(y)*float64(sh)/float64(size)
   x0,y0:=int(fx),int(fy); x1,y1:=x0+1,y0+1; if x1>=sw{x1=sw-1}; if y1>=sh{y1=sh-1}
   tx,ty:=fx-float64(x0),fy-float64(y0)
   var c [4]float64
   pts:=[][3]float64{{float64(x0),float64(y0),(1-tx)*(1-ty)},{float64(x1),float64(y0),tx*(1-ty)},{float64(x0),float64(y1),(1-tx)*ty},{float64(x1),float64(y1),tx*ty}}
   for _,p:=range pts{ r,g,bl,a:=src.At(b.Min.X+int(p[0]),b.Min.Y+int(p[1])).RGBA(); c[0]+=float64(r)*p[2];c[1]+=float64(g)*p[2];c[2]+=float64(bl)*p[2];c[3]+=float64(a)*p[2] }
   dst.SetRGBA(x,y,color.RGBA{uint8(c[0]/257),uint8(c[1]/257),uint8(c[2]/257),uint8(c[3]/257)})
 }}
 return dst
}
func main(){
 f,_:=os.Open(os.Args[1]); img,err:=png.Decode(f); f.Close(); if err!=nil{panic(err)}
 sizes:=[]int{256,128,96,64,48,40,32,24,20,16}
 type e struct{size int; data []byte}; var es []e
 for _,s:=range sizes{ var buf bytes.Buffer; png.Encode(&buf,resize(img,s)); es=append(es,e{s,buf.Bytes()});
   if s==64{ os.WriteFile(os.Args[3],buf.Bytes(),0644) } }
 var out bytes.Buffer
 binary.Write(&out,binary.LittleEndian,[]uint16{0,1,uint16(len(es))})
 off:=6+16*len(es)
 for _,en:=range es{ w:=byte(en.size); if en.size==256{w=0}
   out.Write([]byte{w,w,0,0}); binary.Write(&out,binary.LittleEndian,[]uint16{1,32})
   binary.Write(&out,binary.LittleEndian,uint32(len(en.data))); binary.Write(&out,binary.LittleEndian,uint32(off)); off+=len(en.data) }
 for _,en:=range es{ out.Write(en.data) }
 os.WriteFile(os.Args[2],out.Bytes(),0644); fmt.Println("ico",out.Len())
}
