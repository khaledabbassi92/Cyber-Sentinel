import yaml


class Sentinel:
    def load_inputs_config(self, file_path: str):
        with open(file_path) as file:
            config = yaml.safe_load(file)
        print ("input configs loaded successfuly from", file_path)
        return config
            
    def read_log_file(self, file_path: str):
        pass

if __name__ == "__main__":
    sentinel = Sentinel()
    config = sentinel.load_inputs_config(r"C:\Users\kloo\Desktop\my-siem\config\input_sources.yaml")
    
    app = config["applications"][0]
    path = app["path"]
    print("log path =",path)
