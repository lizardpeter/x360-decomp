// Screen coverage of the ribbon pieces for ribbon_layers.py, at a quarter of 1280 x 720.
// stdin: int32 npieces; per piece: int32 ntri, float32 ntri*6 (NDC x, y per vertex).
// stdout: npieces * W*H uint8 coverage (pixel centre inside a triangle, edges inclusive).
// Build: cc -O3 -o ribbon_raster ribbon_raster.c -lm
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#define W 320
#define H 180
static unsigned char m[W*H];
int main(void){
  int np; if(fread(&np,4,1,stdin)!=1) return 1;
  float *buf=NULL; size_t cap=0;
  for(int p=0;p<np;p++){
    int n; if(fread(&n,4,1,stdin)!=1) return 2;
    if((size_t)n*6>cap){cap=(size_t)n*6; buf=realloc(buf,cap*4);}
    if(n && fread(buf,4,(size_t)n*6,stdin)!=(size_t)n*6) return 3;
    memset(m,0,sizeof m);
    for(int t=0;t<n;t++){
      float *v=buf+t*6; float x[3],y[3];
      for(int k=0;k<3;k++){x[k]=(v[2*k]+1)*0.5f*W; y[k]=(1-v[2*k+1])*0.5f*H;}
      float area=(x[1]-x[0])*(y[2]-y[0])-(x[2]-x[0])*(y[1]-y[0]);
      if(fabsf(area)<1e-12f) continue;
      float minx=fminf(x[0],fminf(x[1],x[2])), maxx=fmaxf(x[0],fmaxf(x[1],x[2]));
      float miny=fminf(y[0],fminf(y[1],y[2])), maxy=fmaxf(y[0],fmaxf(y[1],y[2]));
      int x0=(int)floorf(minx), x1=(int)ceilf(maxx), y0=(int)floorf(miny), y1=(int)ceilf(maxy);
      if(x0<0)x0=0; if(y0<0)y0=0; if(x1>W-1)x1=W-1; if(y1>H-1)y1=H-1;
      float s=area>0?1.f:-1.f;
      for(int py=y0;py<=y1;py++) for(int px=x0;px<=x1;px++){
        float cx=px+0.5f, cy=py+0.5f;
        float e0=s*((x[1]-x[0])*(cy-y[0])-(cx-x[0])*(y[1]-y[0]));
        float e1=s*((x[2]-x[1])*(cy-y[1])-(cx-x[1])*(y[2]-y[1]));
        float e2=s*((x[0]-x[2])*(cy-y[2])-(cx-x[2])*(y[0]-y[2]));
        if(e0>=0&&e1>=0&&e2>=0) m[py*W+px]=1;
      }
    }
    fwrite(m,1,sizeof m,stdout);
  }
  return 0;
}
