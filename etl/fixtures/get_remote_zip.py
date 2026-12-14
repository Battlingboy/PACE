"""Random-access reader for the Zenodo ZIP range API; exact HTTP byte ranges checked."""
import io
import requests
from urllib.parse import urlencode
from zipfile import ZipFile
class RangeView(io.RawIOBase):
    def __init__(self, url, size):
        self.url=url; self.total=size; self.pos=0; self.cache_start=-1; self.cache=b''
        self.session=requests.Session()
    def tell(self): return self.pos
    def seekable(self): return True
    def seek(self, offset, whence=0):
        self.pos=offset if whence==0 else (self.pos if whence==1 else self.total)+offset
        if self.pos<0: raise OSError('invalid seek')
        return self.pos
    def read(self,n=-1):
        if n<0: n=self.total-self.pos
        n=min(n,self.total-self.pos)
        if not n:return b''
        if not self.cache_start<=self.pos or self.pos+n>self.cache_start+len(self.cache):
            a=self.pos; b=min(self.total-1, max(a+n-1,a+32767))
            if b+1==self.total: a=min(a,max(0,b+1-262144))
            rsp=self.session.get(self.url,params={'part':f'{a}-{b}'},headers={'Range':f'bytes={a}-{b}'},timeout=90)
            rsp.raise_for_status()
            if rsp.status_code!=206 or rsp.headers.get('Content-Range','').lower()!=f'bytes {a}-{b}/{self.total}' or len(rsp.content)!=b-a+1:raise OSError('incorrect HTTP range')
            self.cache_start=a; self.cache=rsp.content
        i=self.pos-self.cache_start; self.pos+=n
        return self.cache[i:i+n]
URL='https://zenodo.org/records/18701095/files/scenario_1_autostart_localaccount_pcaps.zip'
SIZE=5910716518
if __name__=='__main__':
    z=ZipFile(RangeView(URL,SIZE))
    for i in z.infolist(): print(i.filename,i.file_size,i.compress_size)
