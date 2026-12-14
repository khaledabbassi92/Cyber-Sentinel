import yaml
from pathlib import Path

class Sentinel:
    def load_inputs_config(self, file_path: str):
        with open(file_path) as file:
            config = yaml.safe_load(file)
        print ("input configs loaded successfuly from", file_path)
        return config
        
    def make_paths_list(self, metadata: dict):
        files_paths = []
        dictsize = len(metadata["applications"])
        for i in range (dictsize):
            temp = metadata["applications"][i]
            files_paths.append(temp["path"])
        print("uploaded files paths:",dictsize)
        return files_paths
            
    def classify_log_files(self, files_paths: list):
        extensions = {
            "log":[],
            "json":[],
            "txt":[]
        }
        for i in range (len(files_paths)):
            extension = Path(files_paths[i]).suffix
            match extension:
                case ".log":
                    extensions["log"].append(files_paths[i])
        print(extensions)
            
    
    def parse_log_files(self, files : list):
        pass

if __name__ == "__main__":
    sentinel = Sentinel()
    configDict = sentinel.load_inputs_config(r"C:\Users\kloo\Desktop\my-siem\config\input_sources.yaml")
    pathsList = sentinel.make_paths_list(configDict)
    sentinel.classify_log_files(pathsList)
