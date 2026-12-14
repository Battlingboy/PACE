"""Seekable HTTP Range reader for public Zenodo archive members; local protected cache."""
import io
import os
import time
import zipfile
from pathlib import Path
import requests

class HTTPFile(io.RawIOBase):
    def __init__(self,url):
        self.url=url
        self.pos=0
        self.http=requests.Session()
        result=self.http.get(url+'?bounds=1',headers={'Range':'bytes=0-0'},timeout=40)
        result.raise_for_status()
        assert result.status_code==206 and result.headers['Content-Range'].startswith('bytes 0-0/')
        self.length=int(result.headers['Content-Range'].split('/')[-1])
    def seek(self,n,whence=0):
        self.pos=n if whence==0 else self.pos+n if whence==1 else self.length+n
        return self.pos
    def tell(self):return self.pos
    def seekable(self):return True
    def read(self,n=-1):
        if n<0:n=self.length-self.pos
        if n<=0 or self.pos>=self.length:return b''
        end=min(self.pos+n,self.length)-1
        for i in range(4):
            try:
                result=self.http.get(f'{self.url}?bytes={self.pos}-{end}',headers={'Range':f'bytes={self.pos}-{end}'},timeout=70)
                result.raise_for_status()
                assert result.status_code==206
                assert result.headers['Content-Range']==f'bytes {self.pos}-{end}/{self.length}'
                data=result.content
                assert len(data)==end-self.pos+1
                self.pos=end+1
                return data
            except Exception:
                if i==3:raise
                time.sleep(1+i)
if __name__=='__main__':
 import sys
 z=zipfile.ZipFile(HTTPFile(sys.argv[1]))
 for v in z.infolist():
  if any(s in v.filename for s in ('pcap','fast.log','auth.log','access.log','eve.json')): print(v.compress_size,v.file_size,v.filename)
